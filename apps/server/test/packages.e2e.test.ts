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
import { IgnoreRulesService } from '../src/scans/ignore-rules.js';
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
    const code = (name: string): NormalizedFinding => ({ fingerprint: `code:${name}`, issueKey: `single:code:${name}`, kind: 'code', tool: 'opengrep', ruleId: name, title: name, severity: 'high', file: 'app.js', line: 1, vulnerabilityId: null, details: {} });
    const look = (id: number, names: string[], at = new Date(Date.now() + HOUR), opts = {}) =>
      app.get(FindingsStore).apply(id, { completed: ['opengrep'], failed: [], findings: names.map(code) }, at, null, opts);
    const list = async (id: number, status: string) =>
      ((await agent.get(`/api/assets/${id}?status=${status}`).expect(200)).body.issues as Array<{ title: string; findings: Array<{ markedFixedAt: string | null; reopenedAt: string | null }> }>).map((i) => ({ title: i.title, marked: !!i.findings[0].markedFixedAt, back: !!i.findings[0].reopenedAt }));
    const decide = (action: string, on: Array<[number, string]>, extra = {}) => agent.post('/api/issues').send({ action, issues: on.map(([assetId, name]) => ({ assetId, key: `single:code:${name}` })), ...extra });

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

  describe('ignoring what comes later too', () => {
    let id = 0;
    const DAY = 24 * 3600_000;
    const dep = (name: string, cve: string, version = '1.0.0'): NormalizedFinding => {
      const f = { fingerprint: `dependency:npm:package-lock.json:${name}:${cve}`, kind: 'dependency' as const, file: 'package-lock.json', details: { ecosystem: 'npm', package: name, installedVersion: version } };
      return { ...f, issueKey: issueKeyFor(f), tool: 'trivy', ruleId: cve, title: `${name} ${cve}`, severity: 'high', line: null, vulnerabilityId: cve };
    };
    const at = (kind: 'code' | 'secret', rule: string, file: string, n: number): NormalizedFinding => ({ fingerprint: `${kind}:${rule}:${file}:${n}`, issueKey: `single:${kind}:${rule}:${file}:${n}`, kind, tool: 'opengrep', ruleId: rule, title: `${rule} ${file} ${n}`, severity: 'high', file, line: n, vulnerabilityId: null, details: {} });
    let clock = 0;
    const look = (...found: NormalizedFinding[]) => app.get(FindingsStore).apply(id, { completed: ['trivy', 'opengrep'], failed: [], findings: found }, new Date(Date.now() + ++clock * 3600_000), null);
    const titles = async (status = 'open') => ((await agent.get(`/api/assets/${id}?status=${status}`).expect(200)).body.issues as Array<{ findings: Array<{ title: string }> }>).flatMap((i) => i.findings.map((f) => f.title)).sort();
    const decide = (action: string, f: NormalizedFinding, extra = {}) => agent.post('/api/issues').send({ action, issues: [{ assetId: id, key: f.issueKey }], ...extra });
    const exploit = (cve: string) => db.prepare("insert or replace into vulnerability_intel (id, known_exploited, updated_at) values (?, 1, 1)").run(cve);

    beforeAll(() => void (id = repository('acme/ignores')));

    it('covers later vulnerabilities in a package, whatever its version, until one is exploited', async () => {
      look(dep('left', 'CVE-A'), dep('other', 'CVE-B'));
      await decide('ignore', dep('left', 'CVE-A'), { reason: 'Build only', scope: 'asset' }).expect(200, { changed: 1 });
      const later = [dep('left', 'CVE-A', '2.0.0'), dep('left', 'CVE-C', '2.0.0'), dep('other', 'CVE-B'), dep('other', 'CVE-D')];
      look(...later);
      expect(await titles()).toEqual(['other CVE-B', 'other CVE-D']);

      exploit('CVE-C'); // the rule ignored it unseen
      exploit('CVE-A'); // a person looked at this one and ignored it
      app.get(IgnoreRulesService).sweep();
      expect(await titles()).toEqual(['left CVE-C', 'other CVE-B', 'other CVE-D']);
      exploit('CVE-E');
      look(...later, dep('left', 'CVE-E', '2.0.0'), dep('left', 'CVE-F', '2.0.0'));
      expect(await titles()).toEqual(['left CVE-C', 'left CVE-E', 'other CVE-B', 'other CVE-D']);
    });

    it('stops when any of it is reopened, and brings it all back', async () => {
      await decide('reopen', dep('left', 'CVE-A', '2.0.0')).expect(200, { changed: 1 });
      expect(await titles('ignored')).toEqual([]);
      expect(db.prepare('select count(*) n from ignore_rules').get()).toEqual({ n: 0 });
    });

    it('covers a rule in a file or the repository, but a secret only in its file', async () => {
      look(at('code', 'eval', 'a.js', 1), at('code', 'eval', 'b.js', 1), at('secret', 'aws', 'test.env', 1));
      await decide('ignore', at('code', 'eval', 'a.js', 1), { reason: 'Test code', scope: 'file' }).expect(200);
      await decide('ignore', at('secret', 'aws', 'test.env', 1), { reason: 'Fake keys', scope: 'asset' }).expect(200);
      look(at('code', 'eval', 'a.js', 9), at('code', 'eval', 'b.js', 1), at('secret', 'aws', 'test.env', 2), at('secret', 'aws', 'prod.env', 1));
      expect(await titles()).toEqual(['aws prod.env 1', 'eval b.js 1']);
      await decide('ignore', at('code', 'eval', 'b.js', 1), { reason: 'We know', scope: 'asset' }).expect(200);
      look(at('code', 'eval', 'c.js', 1), at('secret', 'aws', 'prod.env', 1));
      expect(await titles()).toEqual(['aws prod.env 1']);
      await decide('fixed', at('secret', 'aws', 'prod.env', 1)).expect(200); // no scan closes a secret
    });

    it('brings back what was ignored for a while, with the reason, and drops the rule', async () => {
      look(dep('slow', 'CVE-G'));
      await decide('ignore', dep('slow', 'CVE-G'), { reason: 'After the launch', scope: 'asset', days: 30 }).expect(200);
      app.get(IgnoreRulesService).sweep(new Date(Date.now() + 29 * DAY));
      expect(await titles()).toEqual([]);
      app.get(IgnoreRulesService).sweep(new Date(Date.now() + 31 * DAY));
      const [issue] = (await agent.get(`/api/assets/${id}`).expect(200)).body.issues;
      expect(issue.findings[0]).toMatchObject({ title: 'slow CVE-G', ignoredReason: 'After the launch', ignoredUntil: expect.any(String), ignoreRuleId: null });
      look(dep('slow', 'CVE-G'), dep('slow', 'CVE-H'));
      expect(await titles()).toEqual(['slow CVE-G', 'slow CVE-H']);
      await decide('ignore', dep('slow', 'CVE-G'), { reason: 'After the launch', days: 0 }).expect(400);
    });

    it('undoes one decision without touching an earlier one on the same package', async () => {
      look(dep('twice', 'CVE-J'));
      await decide('ignore', dep('twice', 'CVE-J'), { reason: 'Decided before' }).expect(200);
      look(dep('twice', 'CVE-J'), dep('twice', 'CVE-K'));
      const open = (await agent.get(`/api/assets/${id}`).expect(200)).body.issues.find((i: { key: string }) => i.key === dep('twice', 'CVE-K').issueKey);
      await decide('fixed', dep('twice', 'CVE-K')).expect(200, { changed: 1 });
      await decide('reopen', dep('twice', 'CVE-K'), { findings: open.findings.map((f: { id: number }) => f.id) }).expect(200, { changed: 1 });
      expect(await titles()).toContain('twice CVE-K');
      expect(await titles('ignored')).toContain('twice CVE-J');
    });

    it('keeps the note on how it was fixed when a scan agrees, and when one does not', async () => {
      const note = 'Bumped in https://github.com/acme/ignores/pull/7';
      const [good, bad] = [dep('noted', 'CVE-L'), dep('noted2', 'CVE-M')];
      const noteOf = async (status: string, title: string) => ((await agent.get(`/api/assets/${id}?status=${status}`).expect(200)).body.issues as Array<{ findings: Array<{ title: string; fixedNote: string | null }> }>).flatMap((i) => i.findings).find((f) => f.title === title)?.fixedNote;
      look(good, bad);
      await decide('fixed', good, { note }).expect(200);
      await decide('fixed', bad, { note }).expect(200);
      look(bad);
      expect(await noteOf('fixed', 'noted CVE-L')).toBe(note);
      expect(await noteOf('open', 'noted2 CVE-M')).toBe(note);
      look(); // fixed for real later: the note described an attempt that did not work
      expect(await noteOf('fixed', 'noted2 CVE-M')).toBeNull();
    });
  });

  describe('license rules of a project', () => {
    let [repo, app1, app2] = [0, 0, 0];
    const rules = (p: number, use: string, allowed: string[] = [], denied: string[] = []) => agent.put(`/api/projects/${p}/licenses`).send({ use, allowed, denied });
    const flagged = async (status = 'open') => ((await agent.get(`/api/assets/${repo}?status=${status}`).expect(200)).body.issues as Array<{ title: string }>).map((i) => i.title.split(' ')[0]).sort();

    beforeAll(async () => {
      repo = repository('acme/licensed');
      db.prepare('delete from asset_projects where asset_id = ?').run(repo);
      [app1, app2] = ['App one', 'App two'].map((n) => Number(db.prepare('insert into projects (name) values (?)').run(n).lastInsertRowid));
      const p = (name: string, license: string) => pkg('npm', 'package-lock.json', name, '1.0.0', { licenses: [license] });
      const results: ScanResults = { completed: ['trivy'], failed: [], findings: [], inventory: [p('agpl', 'AGPL-3.0-only'), p('gpl', 'GPL-3.0-or-later'), p('mit', 'MIT'), p('choice', '(MIT OR GPL-3.0-only)'), p('busl', 'BUSL-1.1'), p('text', 'GPLv3')] };
      app.get(FindingsStore).apply(repo, await app.get(LicensesService).resolve(results, repo), new Date(), null);
    });

    it('decide what is a problem, right away, without counting as fixes', async () => {
      expect(await flagged()).toEqual(['agpl', 'gpl', 'text']);
      await agent.put(`/api/projects/${app1}/assets/${repo}`).send({}).expect(204);
      await rules(app1, 'network', [], ['busl-1.1']).expect(204);
      expect(await flagged()).toEqual(['agpl', 'busl']);
      expect(await flagged('fixed')).toEqual([]);
      await rules(app1, 'none').expect(204);
      expect(await flagged()).toEqual([]);
      await rules(app1, 'distribution', ['GPL']).expect(204);
      expect(await flagged()).toEqual(['agpl']);
      await rules(app1, 'none', [], ['MIT', 'GPL']).expect(204);
      expect(await flagged()).toEqual(['choice', 'gpl', 'mit', 'text']);
    });

    it('add up to the strictest when a repository is in several projects', async () => {
      await rules(app1, 'none').expect(204);
      await rules(app2, 'network').expect(204);
      await agent.put(`/api/projects/${app2}/assets/${repo}`).send({}).expect(204);
      expect(await flagged()).toEqual(['agpl']);
      await agent.delete(`/api/projects/${app2}/assets/${repo}`).send({}).expect(204);
      expect(await flagged()).toEqual([]);
      await agent.delete(`/api/projects/${app1}`).send({}).expect(204);
      expect(await flagged()).toEqual(['agpl', 'gpl', 'text']); // in no project: the default
    });

    it('refuse names that are no license, which would silently match nothing', async () => {
      expect((await rules(app2, 'none', ['GPL3']).expect(400)).body.message.join()).toContain('GPL3');
      await rules(app2, 'none', ['MIT'], ['mit']).expect(400);
      await rules(999, 'none').expect(404);
      await rules(app2, 'none', ['gpl', 'mit']).expect(204);
      const p = (await agent.get('/api/projects').expect(200)).body.projects.find((x: { id: number }) => x.id === app2);
      expect(p.licenses).toEqual({ use: 'none', allowed: ['GPL', 'MIT'], denied: [] });
    });
  });
});
