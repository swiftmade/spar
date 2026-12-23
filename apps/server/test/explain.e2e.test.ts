import 'reflect-metadata';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { INestApplication } from '@nestjs/common';
import Database from 'better-sqlite3';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/bootstrap.js';
import { loadConfig } from '../src/config.js';
import { buildSbom } from '../src/packages/sbom.js';
import { FindingsStore } from '../src/scans/findings-store.js';
import type { NormalizedFinding } from '../src/scans/results.js';
import { issueKeyFor } from '../src/scans/grouping.js';
import { FakeGitHub } from './fake-github.js';

const EXPLANATION = { headline: 'Attackers can change shared objects', what: 'A crafted path does it.', affected: 'You are affected if users choose the path.', fix: '' };
const answer = (text: string, x: object = {}) => [200, { id: 'msg_1', type: 'message', role: 'assistant', model: 'claude-opus-5-5', stop_reason: 'end_turn', stop_sequence: null, content: [{ type: 'text', text }], usage: { input_tokens: 1, output_tokens: 1 }, ...x }] as [number, unknown];

const dependency = (name: string, cve: string, details: object = {}, severity: NormalizedFinding['severity'] = 'high'): NormalizedFinding => {
  const f = { kind: 'dependency' as const, tool: 'trivy', ruleId: cve, title: `${name}: ${cve}`, severity, file: 'package-lock.json', line: null, vulnerabilityId: cve, details: { ecosystem: 'npm', package: name, installedVersion: '1.0.0', fixedVersion: '2.0.0', ...details }, fingerprint: `${name}:${cve}` };
  return { ...f, issueKey: issueKeyFor(f) };
};

describe('auto-ignored issues, explanations and package use', () => {
  const gh = new FakeGitHub();
  let app: INestApplication;
  let agent: ReturnType<typeof request.agent>;
  let db: Database.Database;
  let repo = 0;

  const page = async (status: string) => (await agent.get(`/api/assets/${repo}?status=${status}`).expect(200)).body as { issues: Array<{ key: string; title: string; autoReason: string | null; findings: Array<{ id: number; ruleId: string }> }>; autoIgnored: object };
  const titles = async (status: string) => (await page(status)).issues.map((i) => i.findings[0].ruleId).sort();
  const finding = async (cve: string) => [...(await page('open')).issues, ...(await page('auto')).issues].flatMap((i) => i.findings).find((f) => f.ruleId === cve)!.id;
  const scan = (findings: NormalizedFinding[]) =>
    app.get(FindingsStore).apply(
      repo,
      {
        completed: ['trivy'], failed: [], findings,
        inventory: [
          { type: 'npm', target: 'package-lock.json', name: 'express', version: '4.0.0', direct: true, usedIn: { total: 1, places: [{ file: 'src/app.ts', line: 1 }] } },
          { type: 'npm', target: 'package-lock.json', name: 'qs', version: '1.0.0', direct: false, via: [[{ name: 'express', version: '4.0.0' }, { name: 'qs', version: '1.0.0' }]], usedIn: { total: 0, places: [] } },
          { type: 'npm', target: 'package-lock.json', name: 'vite', version: '1.0.0', direct: true, dev: true, licenses: ['GPL-3.0-only'] },
        ],
      },
      new Date(),
      null,
    );
  const all = [dependency('qs', 'CVE-2024-0001', {}, 'medium'), dependency('vite', 'CVE-2024-0002', { dev: true }, 'critical'), dependency('left', 'CVE-2024-0003', {}, 'low')];

  beforeAll(async () => {
    await gh.start();
    const vuln = (id: string, details: string) => ({ id, modified: '2024-01-01T00:00:00Z', summary: `About ${id}`, details, affected: [] });
    gh.osvVulns = { 'CVE-2024-0001': vuln('CVE-2024-0001', 'Long technical text.'), 'CVE-2024-0002': vuln('CVE-2024-0002', 'Other text.') };
    const dir = mkdtempSync(join(tmpdir(), 'spar-explain-'));
    app = await createApp(
      {
        ...loadConfig({
          SPAR_URL: 'https://spar.example.com', SPAR_SECRET_KEY: 'x'.repeat(64), SPAR_SETUP_TOKEN: 'setup-token-for-tests', DATABASE_PATH: join(dir, 'spar.db'), SPAR_WEB_DIST: '/nonexistent',
          SPAR_KEV_URL: `${gh.url}/intel/kev.json`, SPAR_EPSS_URL: `${gh.url}/intel/epss`, SPAR_OSV_URL: `${gh.url}/osv`, SPAR_EOL_URL: `${gh.url}/eol`, SPAR_DEPS_DEV_URL: `${gh.url}/deps`, SPAR_ANTHROPIC_URL: `${gh.url}/anthropic`, SPAR_DOMAIN_CHECK_HOURS: '0',
        }),
        secureCookies: false,
        pollIntervalMs: 0,
      },
      ['error'],
    );
    await app.init();
    agent = request.agent(app.getHttpServer());
    await agent.post('/api/setup').send({ token: 'setup-token-for-tests', email: 'admin@acme.dev', password: 'long enough password' }).expect(201);
    db = new Database(join(dir, 'spar.db'));
    db.prepare("insert into installations (id, account_login, account_type, repository_selection) values (1, 'acme', 'Organization', 'selected')").run();
    repo = Number(db.prepare("insert into assets (type, name) values ('repository', 'acme/web')").run().lastInsertRowid);
    db.prepare("insert into repositories (id, asset_id, installation_id, full_name, default_branch, private, archived) values (1, ?, 1, 'acme/web', 'main', 1, 0)").run(repo);
    db.prepare("insert into vulnerability_intel (id, epss, known_exploited, updated_at) values ('CVE-2024-0003', 0.0001, 0, 0)").run();
    scan(all);
  });
  afterAll(async () => {
    db?.close();
    await app?.close();
    await gh.stop();
  });

  it('puts issues aside with a reason, and leaves them out of every count', async () => {
    expect(await titles('open')).toEqual(['CVE-2024-0001']);
    expect(await titles('auto')).toEqual(['CVE-2024-0002', 'CVE-2024-0003']);
    expect((await page('open')).autoIgnored).toEqual({ dev: 1, unlikely: 1 });
    // The bar says the same on every tab, and in the project as on the asset.
    const standing = { open: { medium: 1 }, autoIgnored: 2, ignored: 0, fixed: 0 };
    for (const view of ['open', 'auto', 'fixed']) expect(await page(view)).toMatchObject({ standing });
    expect((await agent.get('/api/projects/all/issues?status=ignored').expect(200)).body.standing).toEqual(standing);
    const projects = (await agent.get('/api/projects').expect(200)).body;
    expect(projects.total).toEqual({ medium: 1 });
    const overview = (await agent.get('/api/overview').expect(200)).body;
    expect(overview).toMatchObject({ open: 1, urgent: { count: 0 }, severities: { medium: 1 }, autoIgnored: { dev: 1, unlikely: 1 } });
  });

  it('brings one back when asked, for good, until spar may decide again', async () => {
    const { key } = (await page('auto')).issues.find((i) => i.autoReason === 'dev')!;
    const keep = (value: boolean) => agent.post('/api/issues').send({ action: 'keep', keep: value, issues: [{ assetId: repo, key }] });
    expect((await keep(true)).status).toBeLessThan(300);
    expect(await titles('open')).toEqual(['CVE-2024-0001', 'CVE-2024-0002']);
    scan(all);
    expect(await titles('open')).toEqual(['CVE-2024-0001', 'CVE-2024-0002']);
    await keep(false);
    expect(await titles('open')).toEqual(['CVE-2024-0001']);
  });

  it('brings one back by itself once it is exploited in the wild', async () => {
    db.prepare("insert into vulnerability_intel (id, epss, known_exploited, updated_at) values ('CVE-2024-0002', 0.9, 1, 0)").run();
    expect(await titles('open')).toEqual(['CVE-2024-0001', 'CVE-2024-0002']);
    db.prepare("delete from vulnerability_intel where id = 'CVE-2024-0002'").run();
  });

  it('gives the advisory’s own text without a key, and asks nobody', async () => {
    const res = await agent.post(`/api/findings/${await finding('CVE-2024-0001')}/explain`).send({}).expect(200);
    expect(res.body).toEqual({ explanation: null, advisory: 'About CVE-2024-0001\n\nLong technical text.', missing: 'key' });
    expect(gh.claudeCalls).toEqual([]);
    expect((await agent.post(`/api/findings/${await finding('CVE-2024-0003')}/explain`).send({}).expect(200)).body.missing).toBe('advisory');
    await agent.post('/api/findings/9999/explain').send({}).expect(404);
    await request(app.getHttpServer()).post('/api/findings/1/explain').send({}).expect(401);
  });

  it('has Claude explain it once, from the public advisory alone', async () => {
    await agent.put('/api/settings/claude-key').send({ key: `sk-ant-${'t'.repeat(40)}` }).expect(200);
    gh.claude = () => answer(JSON.stringify(EXPLANATION));
    const id = await finding('CVE-2024-0001');
    const [a, b] = await Promise.all([1, 2].map(() => agent.post(`/api/findings/${id}/explain`).send({}).expect(200)));
    expect(a.body.explanation).toMatchObject(EXPLANATION);
    expect(b.body).toEqual(a.body);
    await agent.post(`/api/findings/${id}/explain`).send({}).expect(200);
    expect(gh.claudeCalls).toHaveLength(1);
    const sent = JSON.stringify(gh.claudeCalls[0].body);
    expect(sent).toContain('Long technical text.');
    for (const secret of ['acme', 'src/app.ts', 'package-lock.json', 'admin@']) expect(sent).not.toContain(secret);
  });

  it('says why there is no explanation, and tries again next time', async () => {
    const id = await finding('CVE-2024-0002');
    const ask = async () => (await agent.post(`/api/findings/${id}/explain`).send({}).expect(200)).body;
    gh.claude = () => [401, { type: 'error', error: { type: 'authentication_error', message: 'invalid x-api-key' } }];
    expect(await ask()).toMatchObject({ missing: 'failed', advisory: expect.stringContaining('Other text.'), error: expect.stringContaining('did not accept') });
    gh.claude = () => answer('', { stop_reason: 'refusal', content: [] });
    expect(await ask()).toMatchObject({ missing: 'failed', error: expect.stringContaining('declined') });
    gh.claude = () => answer('{"headline": "half');
    expect(await ask()).toMatchObject({ missing: 'failed', error: expect.stringContaining('could not be read') });
    gh.claude = () => answer(JSON.stringify(EXPLANATION));
    expect(await ask()).toMatchObject({ missing: null, explanation: EXPLANATION });
  });

  it('shows how a package gets in and what imports it', async () => {
    const usage = (await agent.get(`/api/assets/${repo}/usage`).query({ package: 'qs', version: '1.0.0', file: 'package-lock.json' }).expect(200)).body;
    expect(usage).toEqual({
      source: 'https://github.com/acme/web/blob/main',
      direct: false,
      dev: false,
      via: [[{ name: 'express', version: '4.0.0' }, { name: 'qs', version: '1.0.0' }]],
      usedIn: { express: { total: 1, places: [{ file: 'src/app.ts', line: 1 }] }, qs: { total: 0, places: [] } },
    });
  });

  it('keeps development packages out of the SBOM', async () => {
    const sbom = JSON.parse((await agent.get(`/api/assets/${repo}/sbom`).buffer(true).parse((res, done) => { let s = ''; res.on('data', (c) => (s += c)); res.on('end', () => done(null, s)); }).expect(200)).body);
    const names = sbom.components.map((c: { name: string }) => c.name);
    expect(names).toContain('qs');
    expect(names).not.toContain('vite');
    expect(JSON.stringify(sbom.dependencies)).not.toContain('vite');
    // Releases and projects build theirs from package lists of their own.
    const p = { type: 'npm', target: 'package-lock.json', version: '1.0.0', direct: true, purl: null, licenses: null };
    const repository = { name: 'acme/web', url: 'https://github.com/acme/web', commit: null, packages: [{ ...p, name: 'shipped' }, { ...p, name: 'builder', dev: true }] };
    expect(JSON.stringify(buildSbom({ name: 'acme/web', repository }, [repository]))).not.toContain('builder');
  });
});
