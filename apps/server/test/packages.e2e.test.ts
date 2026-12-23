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
import type { InventoryPackage, ScanResults } from '../src/scans/results.js';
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
});
