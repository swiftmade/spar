import 'reflect-metadata';
import { createHmac } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { INestApplication } from '@nestjs/common';
import Database from 'better-sqlite3';
import { strToU8, zipSync } from 'fflate';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { parse } from 'yaml';
import { createApp } from '../src/bootstrap.js';
import { type Config, loadConfig } from '../src/config.js';
import { WORKFLOW_PATH } from '../src/github/setup-pr.js';
import { SyncService } from '../src/github/sync.service.js';
import { IntelService } from '../src/scans/intel.service.js';
import { ScanService } from '../src/scans/scan.service.js';
import { FakeGitHub, type FakeRun } from './fake-github.js';

const PASSWORD = 'long enough password';

// --- Scanner reports, shaped like the real tools' JSON (as spar-action leaves them) ---
const trivy = (vulns: Array<[pkg: string, version: string, id: string, severity: string]>, { dockerfileAsRoot = false } = {}) => ({
  Results: [
    {
      Target: 'package-lock.json',
      Type: 'npm',
      Vulnerabilities: vulns.map(([PkgName, InstalledVersion, VulnerabilityID, Severity]) => ({
        VulnerabilityID,
        PkgName,
        InstalledVersion,
        FixedVersion: '4.17.21',
        Severity,
        Title: `${PkgName} issue`,
      })),
    },
    ...(dockerfileAsRoot
      ? [
          {
            Target: 'Dockerfile',
            Type: 'dockerfile',
            Misconfigurations: [
              { ID: 'DS-0002', Title: 'Image user should not be root', Message: 'Specify a USER', Severity: 'HIGH', Status: 'FAIL', CauseMetadata: { StartLine: 1 } },
            ],
          },
        ]
      : []),
  ],
});
const opengrep = (results: Array<[rule: string, path: string, line: number, code: string]>) => ({
  results: results.map(([check_id, path, line, lines]) => ({
    check_id,
    path,
    start: { line },
    extra: { message: `Problem found by ${check_id}. More detail here.`, severity: 'ERROR', lines, metadata: { cwe: ['CWE-89: SQL injection'] } },
  })),
  errors: [],
});
const SECRET_HASH = 'a'.repeat(64);
const gitleaks = (files: string[], SecretSha256 = SECRET_HASH) =>
  files.map((File, i) => ({ RuleID: 'generic-api-key', Description: 'Generic API key', File, StartLine: i + 1, SecretSha256 }));

function artifact(reports: { trivy?: unknown; opengrep?: unknown; gitleaks?: unknown }, failed: string[] = [], history?: { status: string; secrets?: unknown[] }) {
  const files: Record<string, Uint8Array> = {};
  if (history?.secrets) files['gitleaks-history.json'] = strToU8(JSON.stringify({ schema: 1, secrets: history.secrets }));
  const tools: Record<string, { version: string; status: string }> = {};
  for (const tool of ['trivy', 'opengrep', 'gitleaks'] as const) {
    const ok = !failed.includes(tool) && reports[tool] !== undefined;
    tools[tool] = { version: '1.0', status: ok ? 'ok' : 'failed' };
    if (ok) files[`${tool}.json`] = strToU8(JSON.stringify(reports[tool]));
  }
  files['manifest.json'] = strToU8(JSON.stringify({ schema: 1, event: 'push', history: history?.status ?? null, tools }));
  return zipSync(files);
}

describe('M2: scans in CI, collected by spar', () => {
  const gh = new FakeGitHub();
  let app: INestApplication;
  let agent: ReturnType<typeof request.agent>;
  let config: Config;
  let sync: SyncService;
  let scans: ScanService;
  let intel: IntelService;
  let nextRun = 1000;

  const db = () => new Database(config.databasePath, { readonly: true });
  const assetOf = (repoId: number) =>
    (db().prepare('select asset_id from repositories where id = ?').get(repoId) as { asset_id: number }).asset_id;
  /** The repository's asset page, plus `findings`: every finding of every issue, in display order. */
  const findingsOf = async (repoId: number, status = 'open') => {
    const body = (await agent.get(`/api/assets/${assetOf(repoId)}?status=${status}`).expect(200)).body;
    return { ...body, findings: body.issues.flatMap((i: { findings: unknown[] }) => i.findings) };
  };
  /** The repository's entry in the dashboard (all repositories start unassigned). */
  const assetSummary = async (name: string) =>
    (await agent.get('/api/projects').expect(200)).body.unassigned.assets.find((a: { name: string }) => a.name === `acme/${name}`);
  const repoStatus = async (name: string) =>
    (await agent.get('/api/github').expect(200)).body.installations[0].repositories.find((r: { fullName: string }) => r.fullName === `acme/${name}`);
  const addRun = (repo: string, extra: Partial<FakeRun> = {}): FakeRun => {
    const run: FakeRun = {
      id: ++nextRun,
      repo: `acme/${repo}`,
      event: 'push',
      head_branch: 'main',
      head_sha: `sha-${nextRun}`,
      conclusion: 'success',
      updated_at: new Date(Date.UTC(2027, 0, 1, 0, nextRun - 1000)).toISOString(),
      ...extra,
    };
    gh.runs.push(run);
    return run;
  };

  beforeAll(async () => {
    await gh.start();
    gh.addRepo(201, 'api');
    // Installed by an earlier spar version: a different workflow is already on the default branch.
    gh.addRepo(202, 'old', { files: { [WORKFLOW_PATH]: 'uses: swiftmade/spar/action@v1 # spar M1' } });
    config = {
      ...loadConfig({
        SPAR_URL: 'https://spar.example.com',
        SPAR_SECRET_KEY: 'x'.repeat(64),
        SPAR_SETUP_TOKEN: 'setup-token-for-tests',
        DATABASE_PATH: join(mkdtempSync(join(tmpdir(), 'spar-')), 'spar.db'),
        GITHUB_API_URL: gh.url,
        SPAR_KEV_URL: `${gh.url}/intel/kev.json`,
        SPAR_EPSS_URL: `${gh.url}/intel/epss`,
        SPAR_OSV_URL: `${gh.url}/osv`, SPAR_DEPS_DEV_URL: `${gh.url}/deps`,
        SPAR_EOL_URL: `${gh.url}/eol`,
        SPAR_WEB_DIST: '/nonexistent',
      }),
      secureCookies: false,
      pollIntervalMs: 0,
    };
    app = await createApp(config, ['error']);
    await app.init();
    sync = app.get(SyncService);
    sync.writePauseMs = 0;
    scans = app.get(ScanService);
    intel = app.get(IntelService);
    agent = request.agent(app.getHttpServer());

    await agent.post('/api/setup').send({ token: 'setup-token-for-tests', email: 'admin@acme.dev', password: PASSWORD }).expect(201);
    const { action } = (await agent.get('/api/github/manifest').expect(200)).body;
    await agent.get(`/api/github/manifest/callback?code=good-code&state=${new URL(action).searchParams.get('state')}`).expect(302);
    await sync.syncAll();
  });

  afterAll(async () => {
    await app?.close();
    await gh.stop();
  });

  describe('the workflow', () => {
    it('no longer needs the spar server: no server URL, no id-token, read-only', () => {
      const workflow = parse(gh.prs.find((p) => p.repo === 'acme/api')!.files[WORKFLOW_PATH]);
      expect(workflow.permissions).toEqual({ contents: 'read' });
      expect(workflow.jobs.spar.steps[1]).toEqual({ uses: 'swiftmade/spar-action@v1', with: { job: '${{ inputs.job }}' } });
    });

    it('checks out the full history on pull requests and the weekly scan only', () => {
      const workflow = parse(gh.prs.find((p) => p.repo === 'acme/api')!.files[WORKFLOW_PATH]);
      expect(workflow.jobs.spar.steps[0].with).toEqual({ 'fetch-depth': "${{ (github.event_name == 'pull_request' || github.event_name == 'schedule') && '0' || '1' }}" });
    });

    it('replaces an outdated workflow through an update PR', async () => {
      const pr = gh.prs.find((p) => p.repo === 'acme/old')!;
      expect(pr.files[WORKFLOW_PATH]).toContain('swiftmade/spar-action@v1');
      expect(gh.calls).toContain('PUT /repos/acme/old/contents/.github/workflows/spar.yml');
      expect(await repoStatus('old')).toMatchObject({ setupStatus: 'pr_open' });
    });

    it('says why the first scan has not arrived, once "sync" has looked', async () => {
      for (const pr of gh.prs) gh.merge(pr);
      const look = async () => {
        await agent.post('/api/github/sync').send({}).expect(202);
        await vi.waitFor(async () => expect((await findingsOf(202)).lastRun?.id).toBe(nextRun));
        return assetSummary('old');
      };
      addRun('old', { conclusion: 'cancelled' });
      expect(await look()).toMatchObject({ lastScanAt: null, failedRun: null, repository: { active: true, archived: false } });
      addRun('old', { conclusion: 'failure' });
      expect(await look()).toMatchObject({ lastScanAt: null, failedRun: { url: expect.stringContaining('/actions/runs/'), note: null } });
    });

    it('proposes an update again when spar’s workflow changes after it was merged', async () => {
      for (const pr of gh.prs) gh.merge(pr);
      await sync.syncAll();
      expect(await repoStatus('api')).toMatchObject({ setupStatus: 'installed' });
      const before = gh.prs.length;
      await sync.syncAll();
      expect(gh.prs).toHaveLength(before); // up to date: nothing to propose

      // A stale hash alone, with the right file on GitHub: spar just records it, no PR.
      const setHash = (h: string) => new Database(config.databasePath).prepare('update repositories set workflow_hash = ? where id = 201').run(h);
      setHash('older');
      await sync.syncAll();
      expect(gh.prs).toHaveLength(before);
      expect(await repoStatus('api')).toMatchObject({ setupStatus: 'installed' });

      // A spar release that writes a different workflow: the file on GitHub is now the older version.
      const repo = gh.repos.find((r) => r.full_name === 'acme/api')!;
      repo.files[WORKFLOW_PATH] = repo.files[WORKFLOW_PATH].replace('spar-action@v1', 'spar-action@v0');
      setHash('older');
      await sync.syncAll();
      expect(gh.prs.filter((p) => p.repo === 'acme/api' && p.state === 'open')).toHaveLength(1);
      gh.merge(gh.prs.find((p) => p.repo === 'acme/api' && p.state === 'open')!);
      await sync.syncAll();
      expect(await repoStatus('api')).toMatchObject({ setupStatus: 'installed' });
    });
  });

  describe('collecting results', () => {
    it('turns a default-branch scan into deduplicated findings', async () => {
      addRun('api', {
        artifact: artifact({
          trivy: trivy(
            [
              ['lodash', '4.17.20', 'CVE-2021-23337', 'HIGH'],
              ['lodash', '4.17.20', 'CVE-2020-8203', 'HIGH'],
              ['lodash', '4.17.20', 'CVE-2020-8203', 'HIGH'], // trivy repeats a package found twice
            ],
            { dockerfileAsRoot: true },
          ),
          opengrep: opengrep([
            ['spar.js.sql-string-building', 'src/db.js', 10, "db.query('SELECT ' + id)"],
            ['spar.js.eval-with-expression', 'src/run.js', 3, 'eval(input)'],
          ]),
          gitleaks: gitleaks(['config/a.env', 'config/b.env']), // one secret, two files
        }),
      });
      await scans.collect(201);
      await intel.refresh();

      const { findings, lastRun } = await findingsOf(201);
      expect(lastRun).toMatchObject({ status: 'ingested', findingCount: 6 });
      expect(findings.map((f: { kind: string }) => f.kind).sort()).toEqual(['code', 'code', 'dependency', 'dependency', 'iac', 'secret']);
      const secret = findings.find((f: { kind: string }) => f.kind === 'secret');
      expect(secret.details.locations).toEqual([
        { file: 'config/a.env', line: 1 },
        { file: 'config/b.env', line: 2 },
      ]);
    });

    it('collapses a package’s CVEs into one issue, at its worst severity, with one upgrade', async () => {
      const { issues } = await findingsOf(201);
      const lodash = issues.filter((i: { kind: string }) => i.kind === 'dependency');
      expect(lodash).toHaveLength(1);
      expect(lodash[0]).toMatchObject({
        title: 'lodash 4.17.20: 2 known vulnerabilities',
        severity: 'high',
        knownExploited: true,
        epss: 0.2,
        upgradeTo: '4.17.21',
      });
      expect(lodash[0].findings.map((f: { ruleId: string }) => f.ruleId).sort()).toEqual(['CVE-2020-8203', 'CVE-2021-23337']);
      expect(issues).toHaveLength(5); // 6 findings, the two lodash CVEs as one
    });

    it('counts issues, not CVEs, in the repository list', async () => {
      expect((await assetSummary('api')).openIssues).toEqual({ high: 5 });
    });

    it('puts known exploited vulnerabilities first, then severity, then likelihood of exploitation', async () => {
      const { findings } = await findingsOf(201);
      expect(findings[0]).toMatchObject({ vulnerabilityId: 'CVE-2021-23337', knownExploited: true, epss: 0.2 });
      expect(findings[1]).toMatchObject({ vulnerabilityId: 'CVE-2020-8203', knownExploited: false, epss: 0.05 });
    });

    it('never stores secret text, only its hash', () => {
      const raw = JSON.stringify(db().prepare("select * from findings where kind = 'secret'").all());
      expect(raw).toContain(SECRET_HASH);
    });

    it('does not change findings from a pull request scan', async () => {
      addRun('api', { event: 'pull_request', head_branch: 'feature', artifact: artifact({ trivy: trivy([]), opengrep: opengrep([]), gitleaks: [] }) });
      await scans.collect(201);
      expect((await findingsOf(201)).findings).toHaveLength(6);
      expect((await findingsOf(201)).lastRun).toMatchObject({ event: 'push' });
    });

    it('marks what a completed scanner no longer reports as fixed, but keeps findings of a scanner that failed', async () => {
      addRun('api', {
        artifact: artifact(
          { trivy: trivy([['lodash', '4.17.21', 'CVE-2021-23337', 'HIGH']]), gitleaks: gitleaks(['config/a.env']) },
          ['opengrep'],
        ),
      });
      await scans.collect(201);
      const open = (await findingsOf(201)).findings.map((f: { ruleId: string }) => f.ruleId).sort();
      expect(open).toEqual(['CVE-2021-23337', 'generic-api-key', 'spar.js.eval-with-expression', 'spar.js.sql-string-building']);
      const fixed = (await findingsOf(201, 'fixed')).findings.map((f: { ruleId: string }) => f.ruleId).sort();
      expect(fixed).toEqual(['CVE-2020-8203', 'DS-0002']);
      expect((await findingsOf(201)).lastRun.note).toMatch(/opengrep/);
      // Upgraded but still vulnerable: the finding moves to the issue of the new version.
      const lodash = (await findingsOf(201)).findings.find((f: { ruleId: string }) => f.ruleId === 'CVE-2021-23337');
      expect(lodash.issueKey).toBe('dependency:package-lock.json:lodash:4.17.21');
    });

    it('reopens a fixed finding that comes back', async () => {
      addRun('api', {
        artifact: artifact({
          trivy: trivy([['lodash', '4.17.20', 'CVE-2020-8203', 'HIGH']]),
          opengrep: opengrep([['spar.js.eval-with-expression', 'src/run.js', 9, '  eval(input)  ']]), // moved lines
          gitleaks: [],
        }),
      });
      await scans.collect(201);
      const open = (await findingsOf(201)).findings;
      // The secret is gone from the code, which does not make it safe: only a person closes it.
      expect(open.map((f: { ruleId: string }) => f.ruleId).sort()).toEqual(['CVE-2020-8203', 'generic-api-key', 'spar.js.eval-with-expression']);
      const { issueKey } = open.find((f: { kind: string }) => f.kind === 'secret');
      await agent.post('/api/issues').send({ action: 'fixed', issues: [{ assetId: assetOf(201), key: issueKey }] }).expect(200, { changed: 1 });
      // Same code on another line is the same finding, now pointing at the new line.
      expect(open.find((f: { ruleId: string }) => f.ruleId === 'spar.js.eval-with-expression').line).toBe(9);
    });

    it('keeps an ignored finding ignored, with its reason, until reopened', async () => {
      const target = (await findingsOf(201)).findings.find((f: { ruleId: string }) => f.ruleId === 'CVE-2020-8203');
      const ignore = (reason: string) => agent.post(`/api/assets/${assetOf(201)}/issues/ignore`).send({ key: target.issueKey, reason });
      await ignore('x').expect(400);
      await ignore('Not reachable from our code').expect(201);
      addRun('api', { artifact: artifact({ trivy: trivy([['lodash', '4.17.20', 'CVE-2020-8203', 'HIGH']]), opengrep: opengrep([]), gitleaks: [] }) });
      await scans.collect(201);
      expect((await findingsOf(201, 'ignored')).findings[0]).toMatchObject({ ruleId: 'CVE-2020-8203', ignoredReason: 'Not reachable from our code' });
      await agent.post('/api/issues').send({ action: 'reopen', issues: [{ assetId: assetOf(201), key: target.issueKey }] }).expect(200, { changed: 1 });
      await agent.post('/api/issues').send({ action: 'reopen', issues: [{ assetId: assetOf(201), key: 'single:nope' }] }).expect(200, { changed: 0 });
      expect((await findingsOf(201)).findings.map((f: { ruleId: string }) => f.ruleId)).toContain('CVE-2020-8203');
    });

    it('records runs without results, or with unreadable ones, and does not retry them', async () => {
      addRun('api', { conclusion: 'failure' });
      await scans.collect(201);
      expect((await findingsOf(201)).lastRun).toMatchObject({ status: 'no_results' });
      addRun('api', { artifact: zipSync({ 'manifest.json': strToU8('{"schema": 99}') }) });
      await scans.collect(201);
      expect((await findingsOf(201)).lastRun).toMatchObject({ status: 'failed', note: expect.stringContaining('could not read') });
      const calls = gh.calls.length;
      await scans.collect(201);
      expect(gh.calls.slice(calls).filter((c) => c.includes('/artifacts'))).toEqual([]);
    });

    it('retries a run when GitHub fails while downloading it', async () => {
      const run = addRun('api', { artifact: artifact({ trivy: trivy([]), opengrep: opengrep([]), gitleaks: [] }) });
      gh.failures.push({ match: new RegExp(`/actions/runs/${run.id}/artifacts$`), status: 502, message: 'Bad Gateway', times: 1 });
      await expect(scans.collect(201)).rejects.toThrow(/502/);
      await scans.collect(201);
      expect((await findingsOf(201)).lastRun).toMatchObject({ id: run.id, status: 'ingested' });
    });

    it('collects a re-run of a run that left no results the first time', async () => {
      const run = addRun('api', { conclusion: 'failure' });
      await scans.collect(201);
      expect((await findingsOf(201)).lastRun).toMatchObject({ id: run.id, status: 'no_results' });
      // "Re-run jobs" on GitHub: same run id, next attempt, and this time results.
      Object.assign(run, { run_attempt: 2, conclusion: 'success', artifact: artifact({ trivy: trivy([]), opengrep: opengrep([]), gitleaks: [] }) });
      await scans.collect(201);
      expect((await findingsOf(201)).lastRun).toMatchObject({ id: run.id, status: 'ingested', attempt: 2 });
    });

    it('retries a run whose download failed on the way', async () => {
      const run = addRun('api', { artifact: artifact({ trivy: trivy([]), opengrep: opengrep([]), gitleaks: [] }) });
      gh.failures.push({ match: new RegExp(`^GET /blob/${run.id}$`), status: 503, message: 'storage busy', times: 1 });
      await expect(scans.collect(201)).rejects.toThrow(/503/);
      await scans.collect(201);
      expect((await findingsOf(201)).lastRun).toMatchObject({ id: run.id, status: 'ingested' });
    });

    it('does not lose a push scan behind a page of pull request runs', async () => {
      const push = addRun('api', { artifact: artifact({ trivy: trivy([]), opengrep: opengrep([]), gitleaks: [] }) });
      for (let i = 0; i < 60; i++) addRun('api', { event: 'pull_request', head_branch: `pr-${i}`, pull_requests: [] });
      await scans.collect(201);
      expect((await findingsOf(201)).lastRun).toMatchObject({ id: push.id, status: 'ingested' });
    });

    it('collects at once when the workflow_run webhook arrives', async () => {
      const run = addRun('api', { artifact: artifact({ trivy: trivy([]), opengrep: opengrep([]), gitleaks: [] }) });
      const body = JSON.stringify({
        action: 'completed',
        installation: { id: 1 },
        repository: { id: 201 },
        workflow_run: { path: WORKFLOW_PATH },
      });
      await request(app.getHttpServer())
        .post('/api/github/webhook')
        .set('content-type', 'application/json')
        .set('x-github-event', 'workflow_run')
        .set('x-hub-signature-256', 'sha256=' + createHmac('sha256', gh.webhookSecret).update(body).digest('hex'))
        .send(body)
        .expect(202);
      await scans.collect(201); // queued behind the webhook's collection, so this waits for it
      expect((await findingsOf(201)).lastRun).toMatchObject({ id: run.id, status: 'ingested' });
    });

    it('polls with conditional requests, so a quiet repository costs no rate limit', async () => {
      await scans.collect(201);
      const before = gh.notModified;
      await scans.collect(201);
      expect(gh.notModified).toBe(before + 2); // the runs and the releases: unchanged, answered 304
    });

    it('shows open counts by severity and the last scan in the repository list', async () => {
      const api = await assetSummary('api');
      expect(api.openIssues).toEqual({});
      expect(api.lastScanAt).not.toBeNull();
    });
  });

  describe('Scan now', () => {
    it('starts the workflow on the default branch', async () => {
      await agent.post(`/api/assets/${assetOf(201)}/scan`).send({}).expect(202);
      expect(gh.dispatches).toEqual([{ repo: 'acme/api', ref: 'main' }]);
    });

    it('knows the scan is running until its results are in, and does not start a second one', async () => {
      const scanning = async () => (await agent.get(`/api/assets/${assetOf(201)}`).expect(200)).body.scanning;
      expect(await scanning()).toBe(true);
      await agent.post(`/api/assets/${assetOf(201)}/scan`).send({}).expect(202);
      expect(gh.dispatches).toHaveLength(1);
      await scans.collectRequested(); // not finished yet
      expect(await scanning()).toBe(true);
      addRun('api', { event: 'workflow_dispatch', artifact: artifact({ trivy: trivy([]), opengrep: opengrep([]), gitleaks: [] }) });
      await scans.collectRequested(); // no webhook came
      expect(await scanning()).toBe(false);
      const before = gh.calls.length;
      await scans.collectRequested();
      expect(gh.calls.length).toBe(before); // nothing to wait for, so GitHub is left alone
    });

    it('can be used again when GitHub refused to start the scan', async () => {
      gh.failures.push({ match: /^POST .*\/dispatches$/, status: 403, message: 'no', times: 1 });
      const res = await agent.post(`/api/assets/${assetOf(201)}/scan`).send({});
      expect(res.status).toBeGreaterThanOrEqual(400);
      expect((await agent.get(`/api/assets/${assetOf(201)}`)).body.scanning).toBe(false);
    });

    it('keeps scanning while a workflow update waits for review', async () => {
      const repo = gh.repos.find((r) => r.full_name === 'acme/api')!;
      repo.files[WORKFLOW_PATH] = repo.files[WORKFLOW_PATH].replace('spar-action@v1', 'spar-action@v0');
      new Database(config.databasePath).prepare("update repositories set workflow_hash = 'older' where id = 201").run();
      await sync.syncAll();
      expect(await repoStatus('api')).toMatchObject({ setupStatus: 'pr_open', active: true });
      await agent.post(`/api/assets/${assetOf(201)}/scan`).send({}).expect(202);
      const run = addRun('api', { artifact: artifact({ trivy: trivy([]), opengrep: opengrep([]), gitleaks: [] }) });
      await scans.collectAll();
      expect((await findingsOf(201)).lastRun).toMatchObject({ id: run.id, status: 'ingested' });
      gh.merge(gh.prs.filter((p) => p.repo === 'acme/api' && p.state === 'open').at(-1)!);
      await sync.syncAll();
    });

    it('refuses before the setup PR is merged', async () => {
      gh.addRepo(203, 'new');
      await sync.syncAll();
      const res = await agent.post(`/api/assets/${assetOf(203)}/scan`).send({}).expect(400);
      expect(res.body.message).toMatch(/merge the setup PR/);
    });
  });

  describe('without internet access', () => {
    it('still collects findings; only the exploitability data is missing, and says why', async () => {
      // Fails twice: for the refresh spar starts itself after the scan, and for the one below.
      gh.failures.push({ match: /^GET \/intel\/epss$/, status: 503, message: 'down', times: 2 });
      gh.epss['CVE-2099-0001'] = 0.5;
      addRun('api', { artifact: artifact({ trivy: trivy([['left-pad', '1.0.0', 'CVE-2099-0001', 'LOW']]), opengrep: opengrep([]), gitleaks: [] }) });
      await scans.collect(201);
      await intel.refresh(['CVE-2099-0001']);
      const res = await findingsOf(201);
      expect(res.findings.find((f: { ruleId: string }) => f.ruleId === 'CVE-2099-0001')).toMatchObject({ epss: null });
      expect(res.intelError).toMatch(/503/);
    });
  });

  describe('M3: pull request reviews', () => {
    const empty = { trivy: trivy([]), opengrep: opengrep([]), gitleaks: [] };
    const prRun = (number: number | null, reports: Parameters<typeof artifact>[0], extra: Partial<FakeRun> = {}) =>
      addRun('api', {
        event: 'pull_request',
        head_branch: 'feature',
        pull_requests: number ? [{ number }] : [],
        artifact: artifact(reports),
        ...extra,
      });
    const commentOn = (issue: number) => gh.comments.filter((c) => c.issue === issue);
    let openBefore: string[];

    beforeAll(async () => {
      openBefore = (await findingsOf(201)).findings.map((f: { ruleId: string }) => f.ruleId).sort();
      expect(openBefore).toEqual(['CVE-2099-0001']); // what the default branch has, after the tests above
    });

    it('comments once with what the PR adds, not what the default branch already has', async () => {
      prRun(7, {
        trivy: trivy([
          ['left-pad', '1.0.0', 'CVE-2099-0001', 'LOW'], // already on the default branch
          ['lodash', '4.17.20', 'CVE-2021-23337', 'HIGH'],
        ]),
        opengrep: opengrep([['spar.js.eval-with-expression', 'src/new.js', 4, 'eval(req.body | @admin)']]),
        gitleaks: [],
      });
      await scans.collect(201);
      const [comment] = commentOn(7);
      expect(commentOn(7)).toHaveLength(1);
      expect(comment.body).toContain('<!-- spar:review -->');
      expect(comment.body).toContain('adds **2 new issues** (2 high)');
      expect(comment.body).toContain('`lodash` 4.17.20: lodash issue (CVE-2021-23337) · upgrade to `4.17.21`');
      expect(comment.body).toContain('blob/sha-');
      expect(comment.body).toContain('src/new.js:4');
      expect(comment.body).not.toContain('CVE-2099-0001');
    });

    it('never changes the default branch findings', async () => {
      expect((await findingsOf(201)).findings.map((f: { ruleId: string }) => f.ruleId).sort()).toEqual(openBefore);
    });

    it('edits the same comment on the next push, and credits what the PR fixes', async () => {
      prRun(7, empty); // left-pad removed, and the new problems too
      await scans.collect(201);
      expect(commentOn(7)).toHaveLength(1);
      expect(commentOn(7)[0].body).toContain('No new security findings');
      expect(commentOn(7)[0].body).toContain('fixes **1** existing issue');
    });

    it('stays silent on a PR that never had anything to report', async () => {
      prRun(8, empty);
      await scans.collect(201);
      expect(commentOn(8)).toEqual([]);
      expect((await findingsOf(201)).lastRun.event).not.toBe('pull_request'); // PR scans are not "the last scan"
    });

    it('finds a PR from a fork, which GitHub leaves out of the run', async () => {
      gh.prs.push({ number: 9, repo: 'acme/api', head: 'patch', headOwner: 'forker', headSha: 'sha-fork', state: 'open', merged: false, files: {} });
      prRun(null, { ...empty, gitleaks: gitleaks(['leak.env']) }, { head_branch: 'patch', head_sha: 'sha-fork', head_repository: { owner: { login: 'forker' } } });
      await scans.collect(201);
      expect(commentOn(9)).toHaveLength(1);
      expect(commentOn(9)[0].body).toContain('1 new issue');
    });

    it('posts a new comment if someone deleted spar’s', async () => {
      gh.comments = gh.comments.filter((c) => c.issue !== 9);
      prRun(9, { ...empty, gitleaks: gitleaks(['leak.env']) }, { head_branch: 'patch' });
      await scans.collect(201);
      expect(commentOn(9)).toHaveLength(1);
    });

    it('lists a vulnerable package once, with all its CVEs and the one upgrade that fixes them', async () => {
      prRun(11, {
        ...empty,
        trivy: trivy([
          ['minimist', '1.2.0', 'CVE-2021-44906', 'CRITICAL'],
          ['minimist', '1.2.0', 'CVE-2020-7598', 'MEDIUM'],
        ]),
      });
      await scans.collect(201);
      const body = commentOn(11)[0].body;
      expect(body).toContain('adds **1 new issue** (1 critical)');
      expect(body).toContain('`minimist` 1.2.0: 2 known vulnerabilities (CVE-2021-44906, CVE-2020-7598) · upgrade to `4.17.21`');
    });

    it('keeps scanner text from breaking the table or mentioning people', async () => {
      prRun(10, { ...empty, opengrep: opengrep([['custom|rule @admin', 'a.js', 1, 'x']]) });
      await scans.collect(201);
      const body = commentOn(10)[0].body;
      expect(body).toContain('custom\\|rule @\u200badmin');
      expect(body).not.toMatch(/(^|[^\u200b])@admin/);
    });

    it('does not credit a PR that fixes only some of a package’s CVEs', async () => {
      addRun('api', {
        artifact: artifact({
          ...empty,
          trivy: trivy([
            ['lodash', '4.17.15', 'CVE-2020-8203', 'HIGH'],
            ['lodash', '4.17.15', 'CVE-2021-23337', 'HIGH'],
          ]),
        }),
      });
      await scans.collect(201);
      prRun(7, { ...empty, trivy: trivy([['lodash', '4.17.15', 'CVE-2021-23337', 'HIGH']]) }); // bumps past one CVE
      await scans.collect(201);
      expect(commentOn(7)[0].body).not.toContain('fixes');
      prRun(7, empty); // now both are gone
      await scans.collect(201);
      expect(commentOn(7)[0].body).toContain('fixes **1** existing issue');
    });

    it('does not credit a PR for removing a secret, but reports one that puts it back', async () => {
      const hash = 'b'.repeat(64);
      const leak = { ...empty, gitleaks: gitleaks(['config/b.env'], hash) };
      addRun('api', { artifact: artifact(leak) });
      await scans.collect(201);
      prRun(12, { ...leak, opengrep: opengrep([['spar.js.eval-with-expression', 'src/new.js', 4, 'eval(x)']]) });
      await scans.collect(201);
      expect(commentOn(12)[0].body).toContain('adds **1 new issue**'); // the secret is on the default branch already
      prRun(12, empty); // removes the secret
      await scans.collect(201);
      expect(commentOn(12)[0].body).not.toContain('fixes');

      addRun('api', { artifact: artifact(empty) }); // gone from the default branch, still open
      await scans.collect(201);
      prRun(13, leak);
      await scans.collect(201);
      expect(commentOn(13)[0].body).toContain('**Secret:** Generic API key');
      prRun(14, { ...empty, gitleaks: gitleaks(['test/b.test.env'], hash) }); // was in the app, so it is real in a test too
      await scans.collect(201);
      expect(commentOn(14)[0].body).toContain('**Secret:** Generic API key');
      prRun(15, { ...empty, gitleaks: gitleaks(['test/c.test.env'], 'c'.repeat(64)) }); // never anywhere else: made up
      await scans.collect(201);
      expect(commentOn(15)).toEqual([]);
      await agent.post('/api/issues').send({ action: 'fixed', issues: [{ assetId: assetOf(201), key: `single:secret:generic-api-key:${hash}` }] }).expect(200, { changed: 1 });
    });

    it('lists reviewed pull requests on the repository page', async () => {
      const { pullRequests } = await findingsOf(201);
      expect(pullRequests.map((p: { number: number }) => p.number).sort((a: number, b: number) => a - b)).toEqual([7, 9, 10, 11, 12, 13, 14]);
      expect(pullRequests.find((p: { number: number }) => p.number === 7)).toMatchObject({ newCount: 0, fixedCount: 1 });
    });
  });

  describe('secrets in git history, on the weekly scan', () => {
    const nothing = { trivy: trivy([]), opengrep: opengrep([]), gitleaks: [] };
    const hash = (n: number) => String(n).repeat(64);
    const inHistory = (n: number, file = 'old/app.env') => ({ RuleID: 'generic-api-key', Description: `Key ${n}`, SecretSha256: hash(n), Commit: 'c'.repeat(40), Date: '2024-01-02T03:04:05Z', Locations: [{ File: file, StartLine: 1 }] });
    const secretsOf = async () => (await findingsOf(201)).findings.filter((f: { kind: string }) => f.kind === 'secret');
    const markFixed = (n: number) => agent.post('/api/issues').send({ action: 'fixed', issues: [{ assetId: assetOf(201), key: `single:secret:generic-api-key:${hash(n)}` }] }).expect(200, { changed: 1 });
    const noteOf = async (extra: Partial<FakeRun>) => {
      addRun('api', extra);
      await scans.collect(201);
      return (await findingsOf(201)).lastRun.note;
    };
    /** A weekly scan that is still running while a newer one is collected, and is there once `finish` is called. */
    const slow = (extra: Partial<FakeRun>) => {
      const run = addRun('api', { event: 'schedule', ...extra });
      gh.runs.splice(gh.runs.indexOf(run), 1);
      return { run, finish: async () => (gh.runs.push(run), scans.collect(201)) };
    };
    const recorded = (id: number) => db().prepare('select status, note from scan_runs where id = ?').get(id);

    it('says on the repository page when nobody could look, but not when it was not due', async () => {
      expect(await noteOf({ event: 'schedule', artifact: artifact(nothing, [], { status: 'ok', secrets: [] }) })).toBeNull();
      expect(await noteOf({ artifact: artifact(nothing) })).toBeNull();
      expect(await noteOf({ event: 'schedule', artifact: artifact(nothing, [], { status: 'failed' }) })).toMatch(/git history/i);
      expect(await noteOf({ event: 'schedule', artifact: artifact(nothing, [], { status: 'shallow' }) })).toMatch(/in full/);
      expect(await noteOf({ event: 'schedule', artifact: artifact(nothing, ['opengrep'], { status: 'failed' }) })).toMatch(/opengrep.*git history/i);
    });

    it('keeps saying so until a weekly scan could look, whatever is scanned in between', async () => {
      const missed = async () => (await findingsOf(201)).historyMissed;
      const weekly = async (status: 'ok' | 'failed' | 'shallow') => {
        addRun('api', { event: 'schedule', artifact: artifact(nothing, [], { status, ...(status === 'ok' && { secrets: [] }) }) });
        await scans.collect(201);
      };
      await weekly('ok');
      expect(await missed()).toBeNull();
      await weekly('failed');
      const first = await missed();
      expect(first).toEqual({ reason: 'failed', since: expect.any(String) });
      addRun('api', { artifact: artifact(nothing) });
      await scans.collect(201);
      expect(await missed()).toEqual(first);
      await weekly('shallow');
      expect(await missed()).toEqual({ reason: 'shallow', since: first.since });
      await weekly('ok');
      expect(await missed()).toBeNull();

      const { finish } = slow({ artifact: artifact(nothing, [], { status: 'failed' }) }); // overtaken by a push
      addRun('api', { artifact: artifact(nothing) });
      await scans.collect(201);
      await finish();
      expect(await missed()).toMatchObject({ reason: 'failed' });
      await weekly('ok');
    });

    it('takes only that from a weekly scan that finished after a newer one, and once', async () => {
      const { run, finish } = slow({ artifact: artifact({ ...nothing, opengrep: opengrep([['spar.js.eval-with-expression', 'src/gone.js', 4, 'eval(gone)']]) }, [], { status: 'ok', secrets: [inHistory(1), inHistory(2)] }) });
      addRun('api', { artifact: artifact({ ...nothing, gitleaks: gitleaks(['src/now.env'], hash(2)) }) });
      await scans.collect(201);
      await finish();
      expect((await secretsOf()).sort((a: { ruleId: string; file: string }, b: { file: string }) => a.file.localeCompare(b.file))).toMatchObject([
        { title: 'Key 1', file: 'old/app.env', goneAt: expect.any(String) },
        { file: 'src/now.env', goneAt: null },
      ]);
      expect((await findingsOf(201)).findings.map((f: { file: string }) => f.file)).not.toContain('src/gone.js');
      expect(recorded(run.id)).toEqual({ status: 'skipped', note: expect.stringMatching(/newer scan.*git history/i) });
      const calls = gh.calls.length;
      await scans.collect(201);
      expect(gh.calls.slice(calls).filter((c) => c.includes('/artifacts'))).toEqual([]);
      await markFixed(1);
      await markFixed(2);
    });

    it('skips such a scan when it has nothing to take', async () => {
      for (const extra of [{}, { artifact: zipSync({ 'manifest.json': strToU8('{"schema": 99}') }) }, { artifact: artifact(nothing, [], { status: 'failed' }) }, { event: 'push', artifact: artifact(nothing) }]) {
        const { run, finish } = slow(extra);
        addRun('api', { artifact: artifact(nothing) });
        await scans.collect(201);
        await finish();
        expect(recorded(run.id)).toMatchObject({ status: 'skipped', note: expect.stringContaining('A newer scan was already applied.') });
      }
      expect(await secretsOf()).toEqual([]);
    });
  });

  describe('dependencies matched against OSV', () => {
    // trivy as of the scan: it knows lodash's CVE but not yet minimist's newer one, and lists every package.
    const withPackages = () => ({
      trivy: {
        Results: [
          {
            Target: 'package-lock.json',
            Type: 'npm',
            Packages: [
              { Name: 'lodash', Version: '4.17.20', Relationship: 'direct' },
              { Name: 'minimist', Version: '1.2.0', Relationship: 'indirect' },
            ],
            Vulnerabilities: [{ VulnerabilityID: 'CVE-2021-23337', PkgName: 'lodash', InstalledVersion: '4.17.20', FixedVersion: '4.17.21', Severity: 'HIGH', Title: 'lodash issue' }],
          },
        ],
      },
      opengrep: opengrep([]),
      gitleaks: [],
    });

    beforeAll(() => {
      const vuln = (id: string, alias: string, name: string, fixed: string, severity: string) => ({
        id,
        modified: '2026-01-01T00:00:00Z',
        aliases: [alias],
        summary: `${name} advisory`,
        database_specific: { severity },
        affected: [{ package: { ecosystem: 'npm', name }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed }] }] }],
      });
      gh.osvVulns = {
        'GHSA-35jh-r3h4-6jhm': vuln('GHSA-35jh-r3h4-6jhm', 'CVE-2021-23337', 'lodash', '4.17.21', 'HIGH'),
        'GHSA-vh95-rmgr-6w4m': vuln('GHSA-vh95-rmgr-6w4m', 'CVE-2020-7598', 'minimist', '1.2.2', 'MODERATE'),
      };
      gh.osvAffects = { 'npm|lodash|4.17.20': ['GHSA-35jh-r3h4-6jhm'], 'npm|minimist|1.2.0': ['GHSA-vh95-rmgr-6w4m'] };
    });

    it('finds what trivy did not know yet, and keeps trivy’s fingerprints for what it did', async () => {
      addRun('api', { artifact: artifact(withPackages()) });
      await scans.collect(201);
      const { findings } = await findingsOf(201);
      const byRule = Object.fromEntries(findings.map((f: { ruleId: string; tool: string }) => [f.ruleId, f.tool]));
      expect(byRule).toMatchObject({ 'CVE-2021-23337': 'osv', 'CVE-2020-7598': 'osv' });
    });

    it('reviews a PR with the same packages as adding nothing, though trivy alone would differ', async () => {
      addRun('api', { event: 'pull_request', head_branch: 'deps', pull_requests: [{ number: 21 }], artifact: artifact(withPackages()) });
      await scans.collect(201);
      const comments = gh.comments.filter((c) => c.issue === 21);
      expect(comments).toEqual([]); // nothing new, nothing fixed: no comment
    });
  });

  describe('projects and assets', () => {
    const projectsPage = async () => (await agent.get('/api/projects').expect(200)).body;
    const issuesIn = async (project: number | 'unassigned') =>
      (await agent.get(`/api/projects/${project}/issues`).expect(200)).body.issues.map((i: { title: string }) => i.title).sort();
    let shop: number;
    let blog: number;

    it('starts with every asset unassigned, and creates projects with unique names', async () => {
      const before = await projectsPage();
      expect(before.projects).toEqual([]);
      expect(before.unassigned.assets.map((a: { name: string }) => a.name)).toContain('acme/api');
      shop = (await agent.post('/api/projects').send({ name: 'Shop' }).expect(201)).body.id;
      blog = (await agent.post('/api/projects').send({ name: 'Blog' }).expect(201)).body.id;
      await agent.post('/api/projects').send({ name: 'Shop' }).expect(409);
      await agent.post('/api/projects').send({ name: '  ' }).expect(400);
    });

    it('creates a project with assets in it, and adds several at once: all or none', async () => {
      const [api, old] = [assetOf(201), assetOf(202)];
      const inProject = async (id: number) => (await projectsPage()).projects.find((p: { id: number }) => p.id === id)?.assets.map((a: { id: number }) => a.id).sort();
      await agent.post('/api/projects').send({ name: 'Broken', assetIds: [api, 99999] }).expect(404);
      expect((await projectsPage()).projects.map((p: { name: string }) => p.name)).not.toContain('Broken');
      const id = (await agent.post('/api/projects').send({ name: 'Picked', assetIds: [api] }).expect(201)).body.id;
      expect(await inProject(id)).toEqual([api]);
      await agent.post(`/api/projects/${id}/assets`).send({ assetIds: [old, 99999] }).expect(404);
      expect(await inProject(id)).toEqual([api]);
      await agent.post(`/api/projects/${id}/assets`).send({ assetIds: [api, old] }).expect(204);
      expect(await inProject(id)).toEqual([api, old].sort());
      // A repository is in one project: choosing it for another moves it.
      const next = (await agent.post('/api/projects').send({ name: 'Next', assetIds: [old] }).expect(201)).body.id;
      expect(await inProject(id)).toEqual([api]);
      expect(await inProject(next)).toEqual([old]);
      await agent.delete(`/api/projects/${next}`).send({}).expect(204);
      await agent.post('/api/projects/99999/assets').send({ assetIds: [api] }).expect(404);
      await agent.delete(`/api/projects/${id}`).send({}).expect(204);
    });

    it('moves an asset into a project, with its issues', async () => {
      const api = assetOf(201);
      await agent.put(`/api/projects/${shop}/assets/${api}`).send({}).expect(204);
      const page = await projectsPage();
      const shopRow = page.projects.find((p: { id: number }) => p.id === shop);
      expect(shopRow.assets.map((a: { name: string }) => a.name)).toEqual(['acme/api']);
      expect(page.unassigned.assets.map((a: { name: string }) => a.name)).not.toContain('acme/api');
      expect(await issuesIn(shop)).toEqual((await findingsOf(201)).issues.map((i: { title: string }) => i.title).sort());
      expect(shopRow.openIssues).toEqual(page.total);
    });

    it('shows a shared host’s host-wide issues in every project, and attributed ones only where they belong', async () => {
      const w = new Database(config.databasePath);
      const asset = (type: string, name: string) => Number(w.prepare('insert into assets (type, name) values (?, ?)').run(type, name).lastInsertRowid);
      const host = asset('host', 'web-1');
      const blogDomain = asset('domain', 'blog.acme.dev');
      const finding = (title: string, attributedTo: number | null) =>
        w
          .prepare(
            `insert into findings (asset_id, attributed_asset_id, attribution, fingerprint, issue_key, kind, tool, rule_id, title, severity, details,
               first_seen_run_id, last_seen_run_id, first_seen_at, last_seen_at) values (?, ?, ?, ?, ?, 'iac', 'spar-agent', 'r', ?, 'high', '{}', 0, 0, 0, 0)`,
          )
          .run(host, attributedTo, attributedTo ? 'php-fpm pool blog → server_name blog.acme.dev' : null, title, `single:${title}`, title);
      finding('SSH allows password login', null);
      finding('PHP 7.4 serves the app', blogDomain);
      w.close();

      for (const [project, id] of [[shop, host], [blog, host], [blog, blogDomain]] as const) {
        await agent.put(`/api/projects/${project}/assets/${id}`).send({}).expect(204);
      }
      expect(await issuesIn(shop)).toContain('SSH allows password login');
      expect(await issuesIn(shop)).not.toContain('PHP 7.4 serves the app');
      expect(await issuesIn(blog)).toEqual(['PHP 7.4 serves the app', 'SSH allows password login']);

      // The organization total counts the shared SSH issue once, though it shows in two projects.
      const page = await projectsPage();
      const sum = (c: Record<string, number>) => Object.values(c).reduce((a, b) => a + b, 0);
      const perProject = page.projects.map((p: { openIssues: Record<string, number> }) => sum(p.openIssues));
      expect(sum(page.total)).toBeLessThan(perProject.reduce((a: number, b: number) => a + b, 0));
    });

    it('lists every asset’s issues in one queue, whatever their projects', async () => {
      const all = (await issuesIn('all' as unknown as number)).length;
      const page = await projectsPage();
      const perAsset = [...page.unassigned.assets, ...page.projects.flatMap((p: { assets: unknown[] }) => p.assets)] as Array<{ id: number }>;
      const distinct = [...new Set(perAsset.map((a) => a.id))];
      let sum = 0;
      for (const id of distinct) sum += (await agent.get(`/api/assets/${id}`).expect(200)).body.issues.length;
      expect(all).toBe(sum);
      expect(all).toBeGreaterThan(0);
    });

    it('keeps assets when a project is deleted; those in no other project become unassigned', async () => {
      await agent.patch(`/api/projects/${blog}`).send({ name: 'Blog & docs' }).expect(200);
      await agent.delete(`/api/projects/${shop}`).send({}).expect(204);
      const page = await projectsPage();
      expect(page.projects.map((p: { name: string }) => p.name)).toEqual(['Blog & docs']);
      expect(page.unassigned.assets.map((a: { name: string }) => a.name)).toContain('acme/api');
      expect(page.unassigned.assets.map((a: { name: string }) => a.name)).not.toContain('web-1'); // still in the blog
    });
  });

  describe('an SBOM per release', () => {
    const release = (id: number, tag_name: string, published_at: string, extra = {}) => gh.releases.push({ id, repo: 'acme/api', tag_name, published_at, sha: `sha-of-${tag_name}`, ...extra });
    const list = async () => ((await agent.get(`/api/assets/${assetOf(201)}/releases`).expect(200)).body as Array<{ tag: string; status: string; note: string | null }>).map((r) => [r.tag, r.status, r.note]);
    const withPackages = (version: string) => artifact({ trivy: { Results: [{ Target: 'package-lock.json', Type: 'npm', Packages: [{ Name: 'left-pad', Version: version, Relationship: 'direct', Identifier: { PURL: `pkg:npm/left-pad@${version}` }, Licenses: ['MIT'] }] }] }, opengrep: opengrep([]), gitleaks: [] });
    const soon = (minutes: number) => new Date(Date.now() + minutes * 60_000).toISOString();
    const lastRun = async () => (await agent.get(`/api/assets/${assetOf(201)}`).expect(200)).body.lastRun;

    it('leaves releases from before alone, and scans new ones by themselves', async () => {
      new Database(config.databasePath).prepare('update repositories set releases_since = null where id = 201').run();
      release(1, 'v1.0', '2026-01-01T00:00:00Z', { workflow: false });
      gh.dispatches = [];
      await scans.collect(201);
      expect(await list()).toEqual([['v1.0', 'listed', null]]);
      release(2, 'v2.0', soon(1));
      release(3, 'v2.1-beta', soon(1), { prerelease: true });
      await scans.collect(201);
      await scans.collect(201);
      expect(gh.dispatches).toEqual([{ repo: 'acme/api', ref: 'v2.0' }]);
      expect(await list()).toEqual([['v2.0', 'scanning', null], ['v1.0', 'listed', null]]);
    });

    it('keeps the SBOM of the released code, without touching what is known about the default branch', async () => {
      const [before, open] = [await lastRun(), (await findingsOf(201)).findings.length];
      addRun('api', { event: 'workflow_dispatch', head_branch: 'v2.0', head_sha: 'sha-of-v2.0', artifact: withPackages('1.3.0') });
      await scans.collect(201);
      expect((await list())[0]).toEqual(['v2.0', 'ready', null]);
      expect(await lastRun()).toEqual(before);
      expect((await findingsOf(201)).findings.length).toBe(open);
      const get = async () => (await agent.get(`/api/assets/${assetOf(201)}/releases/2/sbom`).expect(200));
      const res = await get();
      expect(res.headers['content-disposition']).toContain('acme-api-v2.0.cdx.json');
      const bom = JSON.parse(res.text ?? res.body.toString());
      expect(bom.metadata.component).toMatchObject({ name: 'acme/api', version: 'v2.0', properties: [{ name: 'spar:commit', value: 'sha-of-v2.0' }] });
      expect(bom.components.map((c: { purl: string }) => c.purl)).toEqual(['pkg:npm/left-pad@1.3.0']);

      // Someone runs the workflow on the tag again: the SBOM stays as it was.
      addRun('api', { event: 'workflow_dispatch', head_branch: 'v2.0', head_sha: 'moved', artifact: withPackages('9.9.9') });
      await scans.collect(201);
      expect(JSON.parse((await get()).text ?? (await get()).body.toString())).toEqual(bom);
    });

    it('says why a release has no SBOM', async () => {
      const scan = (id: number) => agent.post(`/api/assets/${assetOf(201)}/releases/${id}/scan`).send({});
      await scan(1).expect(202);
      expect((await list())[1]).toEqual(['v1.0', 'failed', expect.stringContaining('before spar was added')]);
      await scan(99).expect(404);

      release(4, 'v3.0', soon(2));
      await scans.collect(201);
      addRun('api', { event: 'workflow_dispatch', head_branch: 'v3.0', head_sha: 'something-else', artifact: withPackages('1.3.0') });
      await scans.collect(201);
      expect((await list())[0]).toEqual(['v3.0', 'failed', expect.stringContaining('not on sha-of-')]);

      await scan(4).expect(202); // and trying again works
      addRun('api', { event: 'workflow_dispatch', head_branch: 'v3.0', head_sha: 'sha-of-v3.0', artifact: withPackages('1.3.0') });
      await scans.collect(201);
      expect((await list())[0]).toEqual(['v3.0', 'ready', null]);
    });
  });
});
