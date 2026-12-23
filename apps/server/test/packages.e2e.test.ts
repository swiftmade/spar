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
import { LicensesService } from '../src/licenses/licenses.service.js';
import { FindingsStore } from '../src/scans/findings-store.js';
import { issueKeyFor } from '../src/scans/grouping.js';
import type { InventoryPackage, NormalizedFinding, ScanResults } from '../src/scans/results.js';
import { FakeGitHub } from './fake-github.js';

const pkg = (type: string, target: string, name: string, version: string, extra: Partial<InventoryPackage> = {}): InventoryPackage => ({ type, target, name, version, direct: false, purl: `pkg:${type}/${name}@${version}`, ...extra });

describe('licenses and SBOMs', () => {
  const gh = new FakeGitHub();
  let app: INestApplication;
  let agent: ReturnType<typeof request.agent>;
  let db: Database.Database;
  let [web, api, waiting, project] = [0, 0, 0, 0];

  const ingest = async (assetId: number, inventory: InventoryPackage[]) => {
    const results: ScanResults = { completed: ['trivy'], failed: [], findings: [], inventory };
    const resolved = await app.get(LicensesService).resolve(results);
    app.get(FindingsStore).apply(assetId, resolved, new Date(), null);
    return resolved;
  };
  const repository = (name: string) => {
    const id = Number(db.prepare("insert into assets (type, name) values ('repository', ?)").run(name).lastInsertRowid);
    db.prepare("insert into repositories (id, asset_id, installation_id, full_name, default_branch, private, archived) values (?, ?, 1, ?, 'main', 1, 0)").run(id + 1000, id, name);
    db.prepare('insert into asset_projects (asset_id, project_id) values (?, ?)').run(id, project);
    return id;
  };
  const issues = async (id: number) => (await agent.get(`/api/assets/${id}`).expect(200)).body.issues as Array<{ key: string; kind: string; title: string; severity: string }>;

  beforeAll(async () => {
    await gh.start();
    gh.licenses = {
      'PYPI|pymupdf|1.24.0': [{ license: 'Dual Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License', spdx: 'non-standard' }],
      'GO|github.com/spf13/cobra|v1.8.0': [{ license: 'Apache-2.0', spdx: 'Apache-2.0' }],
    };
    const dir = mkdtempSync(join(tmpdir(), 'spar-packages-'));
    app = await createApp(
      {
        ...loadConfig({
          SPAR_URL: 'https://spar.example.com', SPAR_SECRET_KEY: 'x'.repeat(64), SPAR_SETUP_TOKEN: 'setup-token-for-tests', DATABASE_PATH: join(dir, 'spar.db'), SPAR_WEB_DIST: '/nonexistent',
          SPAR_KEV_URL: `${gh.url}/intel/kev.json`, SPAR_EPSS_URL: `${gh.url}/intel/epss`, SPAR_OSV_URL: `${gh.url}/osv`, SPAR_EOL_URL: `${gh.url}/eol`, SPAR_DEPS_DEV_URL: `${gh.url}/deps`, SPAR_DOMAIN_CHECK_HOURS: '0',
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
    project = Number(db.prepare("insert into projects (name) values ('Shop & Co')").run().lastInsertRowid);
    [web, api, waiting] = ['acme/web', 'acme/api', 'acme/waiting'].map(repository);
  });
  afterAll(async () => {
    db?.close();
    await app?.close();
    await gh.stop();
  });

  it('takes licenses from the lockfile, asks deps.dev for the rest, and asks only once', async () => {
    await ingest(api, [
      pkg('npm', 'package-lock.json', 'lodash', '4.17.21', { licenses: ['MIT'], direct: true }),
      pkg('pip', 'requirements.txt', 'pymupdf', '1.24.0', { direct: true }),
      pkg('pip', 'requirements.txt', 'internal-tool', '1.0.0'),
      pkg('gomod', 'go.mod', 'github.com/spf13/cobra', '1.8.0'),
      pkg('cocoapods', 'Podfile.lock', 'Alamofire', '4.0.0'),
    ]);
    expect(gh.licenseLookups.sort()).toEqual(['GO|github.com/spf13/cobra|v1.8.0', 'PYPI|internal-tool|1.0.0', 'PYPI|pymupdf|1.24.0']);
    const list = (await agent.get(`/api/assets/${api}/packages`).expect(200)).body as Array<{ name: string; licenses: string[] | null; copyleft: string | null }>;
    expect(list.map((p) => [p.name, p.licenses, p.copyleft])).toEqual([
      ['Alamofire', null, null],
      ['github.com/spf13/cobra', ['Apache-2.0'], null],
      ['internal-tool', null, null],
      ['lodash', ['MIT'], null],
      ['pymupdf', ['Dual Licensed - GNU AFFERO GPL 3.0 or Artifex Commercial License'], 'network'],
    ]);
    await ingest(web, [pkg('pip', 'requirements.txt', 'pymupdf', '1.24.0')]);
    expect(gh.licenseLookups).toHaveLength(3);
  });

  it('raises copyleft licenses as one fix across repositories', async () => {
    expect(await issues(api)).toMatchObject([{ kind: 'license', severity: 'medium', title: expect.stringContaining('pymupdf is licensed') }]);
    const { fixes } = (await agent.get(`/api/projects/${project}/issues`).expect(200)).body;
    expect(fixes).toHaveLength(1);
    expect(fixes[0].assets).toHaveLength(2);
    expect(fixes[0].title).toContain('Decide on pymupdf');
  });

  it('closes nothing when deps.dev is down, and closes the issue once the package is gone', async () => {
    gh.failures.push({ match: /^POST \/deps\//, status: 503, message: 'down', times: 1 });
    const results = await ingest(api, [pkg('pip', 'requirements.txt', 'brand-new', '1.0.0')]);
    expect(results.completed).not.toContain('licenses');
    expect(await issues(api)).toHaveLength(1);
    await ingest(api, [pkg('npm', 'package-lock.json', 'lodash', '4.17.21', { licenses: ['MIT'], direct: true }), pkg('npm', 'package-lock.json', 'dual', '1.0.0', { licenses: ['(MIT OR GPL-3.0-only)'] })]);
    expect(await issues(api)).toEqual([]);
  });

  it('exports a CycloneDX SBOM per repository', async () => {
    db.prepare("insert into scan_runs (id, asset_id, event, head_sha, html_url, status, completed_at) values (7, ?, 'push', 'abc123', 'https://x', 'ingested', 1)").run(api);
    const res = await agent.get(`/api/assets/${api}/sbom`).expect(200);
    expect(res.headers['content-type']).toContain('application/vnd.cyclonedx+json');
    expect(res.headers['content-disposition']).toBe('attachment; filename="acme-api.cdx.json"');
    const bom = JSON.parse(res.text ?? res.body.toString());
    expect(bom).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6', metadata: { component: { name: 'acme/api', version: 'abc123' } } });
    expect(bom.components).toEqual([
      { type: 'library', 'bom-ref': 'pkg:npm/dual@1.0.0', name: 'dual', version: '1.0.0', purl: 'pkg:npm/dual@1.0.0', licenses: [{ expression: '(MIT OR GPL-3.0-only)' }], evidence: { occurrences: [{ location: 'package-lock.json' }] } },
      { type: 'library', 'bom-ref': 'pkg:npm/lodash@4.17.21', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', licenses: [{ license: { id: 'MIT' } }], evidence: { occurrences: [{ location: 'package-lock.json' }] } },
    ]);
    expect(bom.dependencies).toEqual([{ ref: 'repository:acme/api', dependsOn: ['pkg:npm/lodash@4.17.21'] }]);
    await agent.get(`/api/assets/${waiting}/sbom`).expect(404);
  });

  it('exports a project, and says which repositories it knows nothing about', async () => {
    const res = await agent.get(`/api/projects/${project}/sbom`).expect(200);
    expect(res.headers['content-disposition']).toBe('attachment; filename="Shop-Co.cdx.json"');
    const bom = JSON.parse(res.text ?? res.body.toString());
    expect(bom.components.filter((c: { type: string }) => c.type === 'application').map((c: { name: string }) => c.name)).toEqual(['acme/api', 'acme/waiting', 'acme/web']);
    expect(bom.compositions).toContainEqual({ aggregate: 'unknown', assemblies: ['repository:acme/waiting'], dependencies: ['repository:acme/waiting'] });
    await request(app.getHttpServer()).get(`/api/projects/${project}/sbom`).expect(401);
  });

  describe('not affected', () => {
    const cve = (id: string, p: InventoryPackage): NormalizedFinding => {
      const f = { fingerprint: `dependency:${p.type}:${p.target}:${p.name}:${id}`, kind: 'dependency' as const, file: p.target, details: { ecosystem: p.type, package: p.name, installedVersion: p.version, fixedVersion: null } };
      return { ...f, issueKey: issueKeyFor(f), tool: 'trivy', ruleId: id, title: `${id} in ${p.name}`, severity: 'high', line: null, vulnerabilityId: id };
    };
    const scan = (id: number, p: InventoryPackage, ...ids: string[]) =>
      app.get(FindingsStore).apply(id, { completed: ['trivy'], failed: [], findings: ids.map((c) => cve(c, p)), inventory: [p] }, new Date(), null);
    const core = (version: string) => pkg('npm', 'package-lock.json', '@babel/core', version, { purl: `pkg:npm/%40babel/core@${version}` });
    const vex = async (path: string) => {
      const res = await agent.get(`/api/${path}/vex`).expect(200);
      return JSON.parse(res.text ?? res.body.toString());
    };
    const sbom = async (path: string) => {
      const res = await agent.get(`/api/${path}/sbom`).expect(200);
      return JSON.parse(res.text ?? res.body.toString());
    };
    const vulnerable = async (id: number, status = 'open') =>
      ((await agent.get(`/api/assets/${id}?status=${status}`).expect(200)).body.issues as Array<{ key: string; kind: string; findings: Array<{ id: number; ruleId: string; justification: string | null; ignoredReason: string | null }> }>).filter((i) => i.kind === 'dependency');
    const claim = (id: number, key: string, body: object) => agent.post(`/api/assets/${id}/issues/ignore`).send({ key, reason: 'Only used in the build', justification: 'code_not_reachable', ...body });

    it('can be said of some of a package’s CVEs, and the VEX points into the SBOM', async () => {
      scan(api, core('7.0.0'), 'CVE-1', 'CVE-2', 'CVE-3');
      const [issue] = await vulnerable(api);
      const id = (rule: string) => issue.findings.find((f) => f.ruleId === rule)!.id;
      await claim(api, issue.key, { justification: 'because' }).expect(400);
      await claim(api, issue.key, { findings: [] }).expect(400);
      await claim(api, issue.key, { findings: [id('CVE-1')] }).expect(201);
      await claim(api, issue.key, { findings: [id('CVE-2')], justification: undefined, reason: 'We accept it' }).expect(201);
      expect((await vulnerable(api))[0].findings.map((f) => f.ruleId)).toEqual(['CVE-3']);

      const [doc, bom] = [await vex(`assets/${api}`), await sbom(`assets/${api}`)];
      const ref = `urn:cdx:${bom.serialNumber.slice('urn:uuid:'.length)}/1#${encodeURIComponent('pkg:npm/%40babel/core@7.0.0')}`;
      expect(doc.vulnerabilities).toEqual([
        { 'bom-ref': 'CVE-1:pkg:npm/%40babel/core@7.0.0', id: 'CVE-1', analysis: { state: 'not_affected', justification: 'code_not_reachable', detail: 'Only used in the build', firstIssued: expect.any(String), lastUpdated: expect.any(String) }, affects: [{ ref }] },
      ]);
    });

    it('is said of a project only when every repository with the package says so', async () => {
      scan(web, core('7.0.0'), 'CVE-1');
      expect((await vex(`projects/${project}`)).vulnerabilities).toEqual([]);
      await claim(web, (await vulnerable(web))[0].key, { justification: 'requires_configuration', reason: 'Setting is off' }).expect(201);
      const [v] = (await vex(`projects/${project}`)).vulnerabilities;
      expect(v.analysis).toMatchObject({ state: 'not_affected', detail: expect.stringMatching(/acme\/(api|web): .*\nacme\/(api|web): /) });
      expect(v.analysis.justification).toBeUndefined();
      const assets = (await agent.get('/api/projects').expect(200)).body.projects[0].assets as Array<{ id: number; notAffected: number }>;
      expect(assets.find((a) => a.id === web)!.notAffected).toBe(1);
    });

    it('asks again when the version changes, keeping what was said; an accepted risk stays accepted', async () => {
      scan(api, core('7.0.1'), 'CVE-1', 'CVE-2');
      const [issue] = await vulnerable(api);
      expect(issue.findings).toMatchObject([{ ruleId: 'CVE-1', justification: 'code_not_reachable', ignoredReason: 'Only used in the build' }]);
      expect((await vulnerable(api, 'ignored'))[0].findings.map((f) => f.ruleId)).toEqual(['CVE-2']);
      expect((await vex(`assets/${api}`)).vulnerabilities).toEqual([]);
    });

    it('is only for vulnerable packages, and leaves the VEX with the package', async () => {
      await ingest(waiting, [pkg('pip', 'requirements.txt', 'pymupdf', '1.24.0')]);
      const [license] = await issues(waiting);
      await claim(waiting, license.key, {}).expect(400);
      expect((await vex(`assets/${web}`)).vulnerabilities).toHaveLength(1);
      app.get(FindingsStore).apply(web, { completed: ['trivy'], failed: [], findings: [], inventory: [pkg('npm', 'package-lock.json', 'other', '1.0.0')] }, new Date(), null);
      expect((await vex(`assets/${web}`)).vulnerabilities).toEqual([]);
    });
  });

  describe('decisions', () => {
    let [one, two] = [0, 0];
    const HOUR = 3600_000;
    const secret = (name: string): NormalizedFinding => ({ fingerprint: `secret:${name}`, issueKey: `single:secret:${name}`, kind: 'secret', tool: 'gitleaks', ruleId: name, title: name, severity: 'high', file: '.env', line: 1, vulnerabilityId: null, details: {} });
    const look = (id: number, names: string[], at = new Date(Date.now() + HOUR), opts = {}) =>
      app.get(FindingsStore).apply(id, { completed: ['gitleaks'], failed: [], findings: names.map(secret) }, at, null, opts);
    const list = async (id: number, status: string) =>
      ((await agent.get(`/api/assets/${id}?status=${status}`).expect(200)).body.issues as Array<{ title: string; findings: Array<{ markedFixedAt: string | null; reopenedAt: string | null }> }>).map((i) => ({ title: i.title, marked: !!i.findings[0].markedFixedAt, back: !!i.findings[0].reopenedAt }));
    const decide = (action: string, on: Array<[number, string]>, extra = {}) => agent.post('/api/issues').send({ action, issues: on.map(([assetId, name]) => ({ assetId, key: `single:secret:${name}` })), ...extra });

    beforeAll(() => {
      [one, two] = ['acme/one', 'acme/two'].map(repository);
      look(one, ['a', 'b', 'c'], new Date(Date.now() - HOUR));
      look(two, ['a'], new Date(Date.now() - HOUR));
    });

    it('ignores and reopens many at once, across assets', async () => {
      await decide('ignore', [[one, 'a']]).expect(400); // no reason
      await decide('delete', [[one, 'a']]).expect(400);
      await decide('ignore', [[one, 'a'], [two, 'a'], [two, 'gone']], { reason: 'Test keys' }).expect(200, { changed: 2 });
      expect(await list(two, 'open')).toEqual([]);
      look(two, ['a']);
      expect(await list(two, 'open')).toEqual([]); // stays ignored when seen again
      await decide('reopen', [[two, 'a']]).expect(200, { changed: 1 });
      expect(await list(two, 'open')).toEqual([{ title: 'a', marked: false, back: false }]);
      await request(app.getHttpServer()).post('/api/issues').send({}).expect(401);
    });

    it('lets the next scan settle what was marked fixed', async () => {
      await decide('fixed', [[one, 'b'], [one, 'c']]).expect(200, { changed: 2 });
      expect(await list(one, 'open')).toEqual([]);
      // Neither an older scan arriving late nor the same packages checked again says anything about the fix.
      look(one, ['a', 'b', 'c'], new Date(Date.now() - 60_000));
      look(one, ['a', 'b', 'c'], undefined, { rematch: true });
      expect(await list(one, 'fixed')).toEqual([{ title: 'b', marked: true, back: false }, { title: 'c', marked: true, back: false }]);

      look(one, ['a', 'c']);
      expect(await list(one, 'fixed')).toEqual([{ title: 'b', marked: false, back: false }]);
      expect(await list(one, 'open')).toEqual([{ title: 'c', marked: true, back: true }]);
      await decide('reopen', [[one, 'b']]).expect(200, { changed: 0 }); // a scan saw it gone

      look(one, ['a', 'b']);
      expect(await list(one, 'open')).toEqual([{ title: 'b', marked: false, back: true }]);
    });

    it('takes back a mark', async () => {
      await decide('fixed', [[one, 'b']]).expect(200, { changed: 1 });
      await decide('reopen', [[one, 'b']]).expect(200, { changed: 1 });
      expect(await list(one, 'open')).toEqual([{ title: 'b', marked: false, back: false }]);
    });
  });
});
