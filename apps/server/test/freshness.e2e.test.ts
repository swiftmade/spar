import 'reflect-metadata';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { INestApplication } from '@nestjs/common';
import Database from 'better-sqlite3';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { FreshnessService } from '../src/advisories/freshness.service.js';
import { OsvService } from '../src/advisories/osv.service.js';
import { AlertsService } from '../src/alerts/alerts.service.js';
import { createApp } from '../src/bootstrap.js';
import { loadConfig } from '../src/config.js';
import { FindingsStore } from '../src/scans/findings-store.js';
import { IntelService } from '../src/scans/intel.service.js';
import type { ScanResults } from '../src/scans/results.js';
import { FakeGitHub } from './fake-github.js';

const advisory = (id: string, pkg: [string, string], extra: object = {}) => ({
  id,
  modified: '2026-01-01T00:00:00Z',
  summary: `${pkg[1]}: ${id}`,
  affected: [{ package: { ecosystem: pkg[0], name: pkg[1] }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '9.9.9' }] }] }],
  ...extra,
});

describe('advisories and alerts', () => {
  const gh = new FakeGitHub();
  let app: INestApplication;
  let agent: ReturnType<typeof request.agent>;
  let db: Database.Database;
  let assetId: number;
  let osv: OsvService;
  let store: FindingsStore;
  let alerts: AlertsService;
  let freshness: FreshnessService;

  // A repository scan as spar-action ≥ 1.2 reports it: trivy's own finding for lodash, and the inventory.
  const scan = (): ScanResults => ({
    completed: ['trivy', 'opengrep', 'gitleaks'],
    failed: [],
    findings: [
      {
        fingerprint: 'dependency:npm:package-lock.json:lodash:CVE-2021-23337',
        issueKey: 'dependency:package-lock.json:lodash:4.17.20',
        kind: 'dependency',
        tool: 'trivy',
        ruleId: 'CVE-2021-23337',
        title: 'trivy title',
        severity: 'high',
        file: 'package-lock.json',
        line: null,
        vulnerabilityId: 'CVE-2021-23337',
        details: { ecosystem: 'npm', package: 'lodash', installedVersion: '4.17.20', fixedVersion: '4.17.21', url: null },
      },
    ],
    inventory: [
      { type: 'npm', target: 'package-lock.json', name: 'lodash', version: '4.17.20', direct: true },
      { type: 'pip', target: 'requirements.txt', name: 'requests', version: '2.31.0', direct: true },
      { type: 'cocoapods', target: 'Podfile.lock', name: 'Alamofire', version: '4.0.0', direct: true },
    ],
  });
  const ingest = async (results: ScanResults) => {
    const resolved = await osv.resolve(results);
    await alerts.afterApply(assetId, store.apply(assetId, resolved, new Date(), null));
    return resolved;
  };
  const open = async () =>
    ((await agent.get(`/api/assets/${assetId}`).expect(200)).body.issues as Array<{ key: string; title: string; severity: string; findings: Array<{ ruleId: string; tool: string; details: Record<string, unknown> }> }>);

  const overview = async () => (await agent.get('/api/overview').expect(200)).body;

  beforeAll(async () => {
    await gh.start();
    gh.kev = [];
    gh.osvVulns = {
      'GHSA-35jh-r3h4-6jhm': advisory('GHSA-35jh-r3h4-6jhm', ['npm', 'lodash'], { aliases: ['CVE-2021-23337'], database_specific: { severity: 'HIGH' } }),
      // One vulnerability, two advisories: GitHub's and PyPA's (which has no severity).
      'GHSA-9wx4-h78v-vm56': advisory('GHSA-9wx4-h78v-vm56', ['PyPI', 'requests'], { aliases: ['CVE-2024-35195'], database_specific: { severity: 'MODERATE' } }),
      'PYSEC-2024-1': advisory('PYSEC-2024-1', ['PyPI', 'requests'], { aliases: ['CVE-2024-35195', 'GHSA-9wx4-h78v-vm56'] }),
      'GHSA-gone-gone-gone': advisory('GHSA-gone-gone-gone', ['PyPI', 'requests'], { withdrawn: '2025-01-01T00:00:00Z' }),
    };
    gh.osvAffects = {
      'npm|lodash|4.17.20': ['GHSA-35jh-r3h4-6jhm'],
      'PyPI|requests|2.31.0': ['GHSA-9wx4-h78v-vm56', 'PYSEC-2024-1', 'GHSA-gone-gone-gone'],
    };
    const dir = mkdtempSync(join(tmpdir(), 'spar-fresh-'));
    app = await createApp(
      {
        ...loadConfig({
          SPAR_URL: 'https://spar.example.com',
          SPAR_SECRET_KEY: 'x'.repeat(64),
          SPAR_SETUP_TOKEN: 'setup-token-for-tests',
          DATABASE_PATH: join(dir, 'spar.db'),
          SPAR_WEB_DIST: '/nonexistent',
          SPAR_KEV_URL: `${gh.url}/intel/kev.json`,
          SPAR_EPSS_URL: `${gh.url}/intel/epss`,
          SPAR_OSV_URL: `${gh.url}/osv`, SPAR_DEPS_DEV_URL: `${gh.url}/deps`,
          SPAR_EOL_URL: `${gh.url}/eol`,
          SPAR_DOMAIN_CHECK_HOURS: '0',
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
    assetId = Number(db.prepare("insert into assets (type, name) values ('repository', 'acme/api')").run().lastInsertRowid);
    [osv, store, alerts, freshness] = [app.get(OsvService), app.get(FindingsStore), app.get(AlertsService), app.get(FreshnessService)];
  });

  afterAll(async () => {
    await app?.close();
    await gh.stop();
  });

  it('checks a webhook with a test message before saving it, and never shows its secret path', async () => {
    await agent.put('/api/settings/alert-webhook').send({ url: `${gh.url}/nope` }).expect(400);
    await agent.put('/api/settings/alert-webhook').send({ url: `${gh.url}/hooks/alerts` }).expect(200);
    expect(gh.alerts).toEqual(['*spar* will post new critical and actively exploited issues here.']);
    const settings = (await agent.get('/api/settings').expect(200)).body;
    expect(settings.alerts).toEqual({ configured: true, host: new URL(gh.url).host, lastError: null });
    gh.alerts = [];
  });

  it('matches the inventory against OSV instead of trivy, merging advisories of one vulnerability', async () => {
    const resolved = await ingest(scan());
    expect(resolved.completed).toContain('osv');
    const issues = await open();
    const lodash = issues.find((i) => i.title.startsWith('lodash'))!;
    // Same fingerprint as trivy's finding: the trivy finding is taken over, not duplicated.
    expect(lodash.findings).toHaveLength(1);
    expect(lodash.findings[0]).toMatchObject({ ruleId: 'CVE-2021-23337', tool: 'osv' });
    const requests = issues.find((i) => i.title.startsWith('requests'))!;
    expect(requests.findings.map((f) => f.ruleId)).toEqual(['CVE-2024-35195']); // GHSA + PYSEC as one, withdrawn left out
    expect(requests.severity).toBe('medium');
    expect(requests.findings[0].details.advisories).toEqual(['GHSA-9wx4-h78v-vm56', 'PYSEC-2024-1']);
    expect(issues.some((i) => i.title.includes('Alamofire'))).toBe(false); // CocoaPods: not covered by OSV here
  });

  it('sends nothing for the first scan: it is the baseline', async () => {
    expect(gh.alerts).toEqual([]);
    // Nor does the overview call it news, or urgent.
    expect(await overview()).toEqual({
      urgent: { count: 0, fixes: [] },
      open: 2,
      severities: expect.any(Object),
      autoIgnored: {},
      week: { new: 0, fixed: 0 },
      alerts: { configured: true, declined: false, lastError: null },
    });
  });

  it('alerts once when a new critical advisory affects a package between scans', async () => {
    gh.osvVulns['GHSA-new1-new1-new1'] = advisory('GHSA-new1-new1-new1', ['npm', 'lodash'], { aliases: ['CVE-2026-1111'], database_specific: { severity: 'CRITICAL' } });
    gh.osvAffects['npm|lodash|4.17.20'].push('GHSA-new1-new1-new1');
    await freshness.run();
    expect(gh.alerts).toHaveLength(1);
    expect(gh.alerts[0]).toContain('*spar: a new issue needs attention*');
    expect(gh.alerts[0]).toMatch(/\*critical\* — lodash 4\.17\.20: 2 known vulnerabilities — acme\/api — <https:\/\/spar\.example\.com\/#\/assets\/\d+\|open in spar>/);
    await freshness.run();
    expect(gh.alerts).toHaveLength(1);
    const { urgent } = await overview();
    expect(urgent.count).toBe(1);
    expect(urgent.fixes[0]).toMatchObject({ title: 'Upgrade lodash to 9.9.9 (new major version)', severity: 'critical', knownExploited: false, issueCount: 1, assets: [{ name: 'acme/api' }] });
    expect((await agent.get('/api/projects')).body.unassigned.exploited).toBe(false);
  });

  it('alerts when CISA adds a known vulnerability to its exploited list, but not for an ignored issue', async () => {
    const requests = (await open()).find((i) => i.title.startsWith('requests'))!;
    await agent.post(`/api/assets/${assetId}/issues/ignore`).send({ key: requests.key, reason: 'not reachable from our code' }).expect(201);
    gh.kev = ['CVE-2021-23337', 'CVE-2024-35195'];
    (app.get(IntelService) as unknown as { kev?: unknown }).kev = undefined; // a day later: the KEV list is downloaded again
    await freshness.run();
    expect(gh.alerts).toHaveLength(2);
    expect(gh.alerts[1]).toContain('*exploited in the wild* — lodash');
    expect(gh.alerts[1]).not.toContain('requests');
    expect((await agent.get('/api/projects')).body.unassigned.exploited).toBe(true);
    expect((await overview()).urgent.fixes[0]).toMatchObject({ title: 'Upgrade lodash to 9.9.9 (new major version)', knownExploited: true });
  });

  it('retries an alert the webhook refused, on the next run', async () => {
    gh.osvVulns['GHSA-new2-new2-new2'] = advisory('GHSA-new2-new2-new2', ['npm', 'lodash'], { aliases: ['CVE-2026-2222'], database_specific: { severity: 'CRITICAL' } });
    gh.osvAffects['npm|lodash|4.17.20'].push('GHSA-new2-new2-new2');
    gh.failures.push({ match: /^POST \/hooks\/alerts$/, status: 500, message: 'down', times: 1 });
    await freshness.run();
    expect(gh.alerts).toHaveLength(2);
    expect((await agent.get('/api/settings')).body.alerts.lastError).toMatch(/500/);
    await alerts.evaluate();
    expect(gh.alerts).toHaveLength(3);
    expect(gh.alerts[2]).toContain('lodash');
  });

  it('keeps trivy’s findings when OSV cannot be reached, and leaves stored findings alone', async () => {
    gh.failures.push({ match: /^POST \/osv\/querybatch$/, status: 503, message: 'down', times: 10 });
    const resolved = await osv.resolve(scan());
    expect(resolved.completed).not.toContain('osv');
    expect(resolved.findings.map((f) => f.tool)).toEqual(['trivy']);
    const before = (await open()).length;
    await freshness.run();
    expect((await open()).length).toBe(before);
    gh.failures = [];
  });

  it('marks a vulnerability fixed when the package is upgraded past it', async () => {
    const upgraded = scan();
    upgraded.findings = [];
    upgraded.inventory = upgraded.inventory!.map((p) => (p.name === 'lodash' ? { ...p, version: '9.9.9' } : p));
    await ingest(upgraded);
    expect((await open()).some((i) => i.title.startsWith('lodash'))).toBe(false);
    expect(await overview()).toMatchObject({ urgent: { count: 0 }, week: { fixed: 1 } });
    expect((await agent.get('/api/projects')).body.unassigned.exploited).toBe(false);
  });

  describe('when OSV pages its answer', () => {
    const LEFT = ['GHSA-left-0001', 'GHSA-left-0002', 'GHSA-left-0003'];
    const RIGHT = ['GHSA-right-0001', 'GHSA-right-0002'];
    let paged: number;

    const npm = (name: string) => ({ type: 'npm', target: 'package-lock.json', name, version: '1.0.0', direct: true });
    const pagedScan = (): ScanResults => ({ ...scan(), inventory: [npm('left'), npm('clean'), npm('right')] });
    const ids = (results: ScanResults) => results.findings.filter((f) => f.tool === 'osv').map((f) => f.ruleId).sort();
    const openIds = async () =>
      ((await agent.get(`/api/assets/${paged}`).expect(200)).body.issues as Array<{ findings: Array<{ ruleId: string; tool: string }> }>).flatMap((i) => i.findings).filter((f) => f.tool === 'osv').map((f) => f.ruleId).sort();
    const asked = () => gh.osvBatches.map((queries) => queries.map((q) => [q.package.name, q.version, q.page_token]));

    beforeAll(async () => {
      db.prepare('delete from packages').run(); // the daily match then looks at this repository only
      paged = Number(db.prepare("insert into assets (type, name) values ('repository', 'acme/paged')").run().lastInsertRowid);
      for (const [name, found] of [['left', LEFT], ['right', RIGHT]] as const) {
        for (const id of found) gh.osvVulns[id] = advisory(id, ['npm', name]);
        gh.osvAffects[`npm|${name}|1.0.0`] = [...found];
      }
      store.apply(paged, await osv.resolve(pagedScan()), new Date(), null);
      expect(await openIds()).toEqual([...LEFT, ...RIGHT]);
    });

    beforeEach(() => {
      gh.osvPageSize = Infinity;
      gh.osvBatches = [];
      gh.osvTamper = (results) => results;
      gh.failures = [];
    });

    it('asks again only for the package with more', async () => {
      gh.osvPageSize = 4;
      const resolved = await osv.resolve(pagedScan());
      expect(resolved.completed).toContain('osv');
      expect(ids(resolved)).toEqual([...LEFT, ...RIGHT]);
      expect(asked()).toEqual([[['left', '1.0.0', undefined], ['clean', '1.0.0', undefined], ['right', '1.0.0', undefined]], [['right', '1.0.0', '1']]]);
    });

    it('goes on for as many rounds as it takes, also for a package OSV did not get to yet', async () => {
      gh.osvPageSize = 1;
      const resolved = await osv.resolve(pagedScan());
      expect(ids(resolved)).toEqual([...LEFT, ...RIGHT]);
      // "right" gets the same token and no advisories until "left" is done.
      expect(asked().slice(1)).toEqual([
        [['left', '1.0.0', '1'], ['right', '1.0.0', '0']],
        [['left', '1.0.0', '2'], ['right', '1.0.0', '0']],
        [['right', '1.0.0', '0']],
        [['right', '1.0.0', '1']],
      ]);
    });

    it('keeps pages with their package past the first 1000 packages', async () => {
      gh.osvPageSize = 1;
      const filler = Array.from({ length: 999 }, (_, i) => npm(`clean-${i}`));
      const resolved = await osv.resolve({ ...pagedScan(), inventory: [npm('left'), ...filler, npm('right')] });
      expect(resolved.findings.filter((f) => f.tool === 'osv').map((f) => [f.details.package, f.ruleId])).toEqual([...LEFT.map((id) => ['left', id]), ...RIGHT.map((id) => ['right', id])]);
    });

    it('counts an advisory once when two pages have it', async () => {
      gh.osvPageSize = 4;
      gh.osvTamper = (results) => (results.length === 1 ? [{ vulns: [{ id: RIGHT[0], modified: gh.osvVulns[RIGHT[0]].modified }, ...results[0].vulns!] }] : results);
      const resolved = await osv.resolve(pagedScan());
      expect(resolved.findings.find((f) => f.ruleId === RIGHT[0])!.details.advisories).toEqual([RIGHT[0]]);
      expect(ids(resolved)).toEqual([...LEFT, ...RIGHT]);
    });

    it('takes a null token for the last page', async () => {
      gh.osvTamper = (results) => results.map((r) => ({ ...r, next_page_token: null }));
      expect(ids(await osv.resolve(pagedScan()))).toEqual([...LEFT, ...RIGHT]);
    });

    it('asks again when OSV did not get to the last package twice in a row', async () => {
      gh.osvPageSize = 4;
      gh.osvTamper = (results) => (gh.osvBatches.length === 2 || gh.osvBatches.length === 3 ? [{ next_page_token: '1' }] : results);
      expect(ids(await osv.resolve(pagedScan()))).toEqual([...LEFT, ...RIGHT]);
      expect(gh.osvBatches).toHaveLength(4);
    });

    it('waits for a batch longer than the 35 seconds OSV gives itself', async () => {
      const timeout = vi.spyOn(AbortSignal, 'timeout');
      await osv.resolve(pagedScan());
      expect(Math.max(...timeout.mock.calls.map(([ms]) => ms))).toBeGreaterThan(35_000);
      timeout.mockRestore();
    });

    let token = 0;
    it.each<[string, RegExp, () => void]>([
      ['the second page fails', /503/, () => {
        gh.osvPageSize = 4;
        gh.failures = [{ match: /^POST \/osv\/querybatch$/, status: 503, message: 'down', times: 1, after: 1 }];
      }],
      ['a token never changes', /same page/, () => (gh.osvTamper = (results) => results.map(() => ({ next_page_token: 'again' })))],
      ['tokens never end', /50 requests/, () => (gh.osvTamper = (results) => results.map(() => ({ next_page_token: `t${token++}` })))],
      ['a result is missing', /2 results for 3 packages/, () => (gh.osvTamper = (results) => results.slice(0, -1))],
      ['an advisory comes back under another id', /GHSA-asked-0001/, () => {
        gh.osvVulns['GHSA-asked-0001'] = advisory('GHSA-other-0001', ['npm', 'right']);
        gh.osvTamper = (results) => results.map((r, i) => (i === 2 ? { vulns: [{ id: 'GHSA-asked-0001', modified: '2026-01-01T00:00:00Z' }] } : r));
      }],
    ])('closes nothing when %s', async (_, error, breakOsv) => {
      breakOsv();
      const resolved = await osv.resolve(pagedScan());
      expect(resolved).toEqual({ ...pagedScan(), failed: ['osv'] }); // the rest as trivy made it
      breakOsv();
      await expect(osv.findingsFor(pagedScan().inventory!)).rejects.toThrow(error);
      store.apply(paged, resolved, new Date(), null);
      expect(await openIds()).toEqual([...LEFT, ...RIGHT]);

      breakOsv();
      await freshness.run();
      expect(await openIds()).toEqual([...LEFT, ...RIGHT]);
    });

    describe('and an asset cannot be matched', () => {
      const down = (times: number) => (gh.failures = [{ match: /^POST \/osv\/querybatch$/, status: 503, message: 'down', times }]);
      const since = async (id = paged) => (await agent.get(`/api/assets/${id}`).expect(200)).body.packagesUncheckedSince;
      const applyScan = async () => store.apply(paged, await osv.resolve(pagedScan()), new Date(), null);

      beforeEach(async () => {
        await freshness.run();
        expect(await since()).toBeNull();
      });

      it('says since when, from the first failed daily match until one works', async () => {
        down(1);
        await freshness.run();
        expect(Date.now() - new Date(await since()).getTime()).toBeLessThan(60_000);

        db.prepare('update assets set packages_unchecked_since = 1767225600 where id = ?').run(paged); // the first failure was days ago
        down(1);
        await freshness.run();
        expect(await since()).toBe('2026-01-01T00:00:00.000Z');

        await freshness.run();
        expect(await since()).toBeNull();
      });

      it('goes by scans too, but not by results without OSV', async () => {
        down(1);
        await applyScan();
        expect(await since()).not.toBeNull();
        store.apply(paged, { completed: ['gitleaks'], failed: ['trivy'], findings: [] }, new Date(), null);
        expect(await since()).not.toBeNull();
        await applyScan();
        expect(await since()).toBeNull();
      });

      it('says it for that asset only, servers included', async () => {
        const server = Number(db.prepare("insert into assets (type, name) values ('host', 'web-1')").run().lastInsertRowid);
        store.apply(server, { completed: ['trivy'], failed: [], findings: [], inventory: [npm('clean')] }, new Date(), null);
        down(2);
        await freshness.run();
        expect([await since(), await since(server)]).not.toContain(null);

        db.prepare('delete from packages where asset_id = ?').run(paged);
        await freshness.run();
        expect(await since(server)).toBeNull();
        expect(await since()).not.toBeNull();
        db.prepare('delete from assets where id = ?').run(server);
        await applyScan();
      });
    });
  });
});
