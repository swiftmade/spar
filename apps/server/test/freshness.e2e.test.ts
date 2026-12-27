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
import type { NormalizedFinding, ScanResults } from '../src/scans/results.js';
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

  it('drops the daily match of packages that a scan replaced while OSV was asked', async () => {
    const upgraded = scan();
    upgraded.findings = [];
    upgraded.inventory = upgraded.inventory!.map((p) => (p.name === 'lodash' ? { ...p, version: '9.9.9' } : p));
    await ingest(scan());
    gh.alerts = [];
    const rematch = osv.rematch.bind(osv);
    const spy = vi.spyOn(osv, 'rematch').mockImplementationOnce(async (id) => {
      const results = await rematch(id);
      await ingest(upgraded);
      return results;
    });
    await freshness.run();
    spy.mockRestore();
    expect((await open()).some((i) => i.title.startsWith('lodash'))).toBe(false);
    expect(gh.alerts).toEqual([]);
  });

  describe('a finding that comes back', () => {
    let id = 0;
    let clock = 0;
    const later = (hours: number) => db.prepare('update alerts set created_at = created_at - @s, sent_at = sent_at - @s where asset_id = @id').run({ s: hours * 3600, id });
    const refuse = () => gh.failures.push({ match: /^POST \/hooks\/alerts$/, status: 500, message: 'down', times: 1 });
    const flaw = (name: string): NormalizedFinding => ({ fingerprint: `flaw:${name}`, issueKey: `single:flaw:${name}`, kind: 'code', tool: 'opengrep', ruleId: 'acme-rule', title: name, severity: 'critical', file: 'src/app.ts', line: 1, vulnerabilityId: null, details: {} });
    // Scans from an hour ago, a second apart: spar catching up on runs that all finished before it alerts on any.
    const apply = (...found: NormalizedFinding[]) => store.apply(id, { completed: ['opengrep', 'trivy'], failed: [], findings: found }, new Date(Date.now() - 3600_000 + ++clock * 1000), null);
    const look = (...found: NormalizedFinding[]) => alerts.afterApply(id, apply(...found));
    const decide = (action: string, name: string, extra = {}) => agent.post('/api/issues').send({ action, issues: [{ assetId: id, key: `single:flaw:${name}` }], ...extra }).expect(200, { changed: 1 });

    beforeEach(async () => {
      id = Number(db.prepare("insert into assets (type, name) values ('repository', 'acme/back')").run().lastInsertRowid);
      await look();
      gh.alerts = [];
    });

    it('alerts again, once each time it returns', async () => {
      await look(flaw('eval'));
      expect(gh.alerts).toEqual([expect.stringMatching(/a new issue needs attention\*\n• \*critical\* — /)]);
      for (const sent of [2, 3]) {
        later(25);
        await look();
        expect(gh.alerts).toHaveLength(sent - 1);
        await look(flaw('eval'));
        await look(flaw('eval'));
        await alerts.evaluate();
        expect(gh.alerts).toHaveLength(sent);
        expect(gh.alerts.at(-1)).toMatch(/spar: an issue needs attention\*\n• \*critical, came back\* — /);
      }
    });

    it('alerts when it was there at the first scan', async () => {
      db.prepare('delete from asset_sources where asset_id = ?').run(id);
      await look(flaw('eval'));
      expect(gh.alerts).toEqual([]);
      await look();
      await look(flaw('eval'));
      expect(gh.alerts).toHaveLength(1);
    });

    it('alerts when it came back before the first scan was looked at', async () => {
      db.prepare('delete from asset_sources where asset_id = ?').run(id);
      const first = apply(flaw('eval'));
      apply();
      apply(flaw('eval'));
      await alerts.afterApply(id, first);
      expect(gh.alerts).toHaveLength(1);
    });

    it('alerts when it is exploited in the wild', async () => {
      const cve: NormalizedFinding = { ...flaw('cve'), kind: 'dependency', tool: 'trivy', severity: 'high', vulnerabilityId: 'CVE-2021-23337', details: { ecosystem: 'npm', package: 'lodash', installedVersion: '4.17.20' } };
      await look(cve);
      later(25);
      await look();
      await look(cve);
      await look(cve);
      expect(gh.alerts).toHaveLength(2);
      expect(gh.alerts[1]).toContain('*exploited in the wild, came back*');
    });

    it('does not say it came back when the news is that it is now exploited', async () => {
      const cve: NormalizedFinding = { ...flaw('cve'), kind: 'dependency', tool: 'trivy', vulnerabilityId: 'CVE-2026-3333', details: { ecosystem: 'npm', package: 'lodash', installedVersion: '4.17.20' } };
      await look(cve);
      later(25);
      await look();
      await look(cve);
      expect(gh.alerts.at(-1)).toContain('*critical, came back*');
      db.prepare("insert into vulnerability_intel (id, known_exploited, updated_at) values ('CVE-2026-3333', 1, 0) on conflict (id) do update set known_exploited = 1").run();
      await alerts.evaluate();
      expect(gh.alerts).toHaveLength(3);
      expect(gh.alerts[2]).toMatch(/a new issue needs attention\*\n• \*exploited in the wild\* — /);
    });

    it('holds a return within a day of the last alert until the day is over, however often it flaps', async () => {
      await look(flaw('eval'));
      for (let i = 0; i < 3; i++) {
        later(5);
        await look();
        await look(flaw('eval'));
      }
      later(8); // 23 hours after the alert
      await look(flaw('eval'));
      expect(gh.alerts).toHaveLength(1);
      later(2);
      await alerts.evaluate();
      await alerts.evaluate();
      expect(gh.alerts).toHaveLength(2);
      expect(gh.alerts[1]).toContain('*critical, came back*');
    });

    it('still sends a held alert when only the daily run is there to, up to 25 hours apart', async () => {
      await look(flaw('eval'));
      await look();
      await look(flaw('eval'));
      later(24 + 25);
      await alerts.evaluate();
      expect(gh.alerts).toHaveLength(2);
    });

    it('says nothing when it was fixed again before the day was over, and does not count that as an alert', async () => {
      await look(flaw('eval'));
      await look();
      await look(flaw('eval'));
      await look();
      later(25);
      await look(flaw('other')); // delivers, with the held alert due
      expect(gh.alerts).toHaveLength(2);
      expect(gh.alerts[1]).not.toContain('eval');
      await look(flaw('eval'), flaw('other'));
      expect(gh.alerts).toHaveLength(3);
      expect(gh.alerts[2]).toContain('eval');
    });

    it('does not call a held alert critical when it came back as less', async () => {
      await look(flaw('eval'));
      await look();
      await look({ ...flaw('eval'), severity: 'high' });
      later(25);
      await alerts.evaluate();
      expect(gh.alerts).toHaveLength(1);
    });

    it('holds a return that happens while its alert is being sent', async () => {
      const post = alerts.post.bind(alerts);
      const spy = vi.spyOn(alerts, 'post').mockImplementationOnce(async (url, text) => {
        apply();
        apply(flaw('eval'));
        await post(url, text);
      });
      await look(flaw('eval'));
      spy.mockRestore();
      await look(flaw('eval'));
      expect(gh.alerts).toHaveLength(1);
      later(25);
      await look(flaw('eval'));
      expect(gh.alerts).toHaveLength(2);
      expect(gh.alerts[1]).toContain('came back');
    });

    it('alerts when a scan contradicts a person who marked it fixed, but not when a person reopens it', async () => {
      await look(flaw('eval'));
      await decide('fixed', 'eval');
      await decide('reopen', 'eval');
      await look(flaw('eval'));
      expect(gh.alerts).toHaveLength(1);
      later(25);
      await decide('fixed', 'eval');
      clock += 7200; // a scan from after the mark
      await look(flaw('eval'));
      expect(gh.alerts.at(-1)).toMatch(/an issue needs attention\*\n• \*critical, marked fixed, but still there\* — /);
      await decide('ignore', 'eval', { reason: 'Not reachable' });
      await decide('reopen', 'eval');
      await look(flaw('eval'));
      expect(gh.alerts).toHaveLength(2);
    });

    it('stays quiet while an ignore rule covers it, and when an ignore expires', async () => {
      await look(flaw('one'), flaw('two'));
      await look(flaw('two'));
      await decide('ignore', 'two', { reason: 'Not reachable', scope: 'file' });
      await look(flaw('one'), flaw('two'));
      const statuses = () => db.prepare('select status from findings where asset_id = ?').pluck().all(id);
      expect(statuses()).toEqual(['ignored', 'ignored']);
      db.prepare('update ignore_rules set until = 1 where asset_id = ?').run(id);
      db.prepare('update findings set ignored_until = 1 where asset_id = ?').run(id);
      await alerts.evaluate();
      expect(statuses()).toEqual(['open', 'open']);
      expect(gh.alerts).toHaveLength(1);
    });

    it('alerts on the daily run when spar stopped before it could', async () => {
      await look(flaw('eval'));
      later(25);
      apply();
      apply(flaw('eval'));
      await alerts.evaluate();
      expect(gh.alerts).toHaveLength(2);
      expect(gh.alerts[1]).toContain('came back');
    });

    it('retries for a day, as one alert, and then drops it', async () => {
      await look(flaw('eval'));
      later(25);
      await look();
      refuse();
      await look(flaw('eval'));
      expect(gh.alerts).toHaveLength(1);
      await look(); // fixed and back again before the first return was delivered
      await look(flaw('eval'));
      await look(flaw('eval'));
      expect(gh.alerts).toHaveLength(2);

      later(25);
      await look();
      refuse();
      await look(flaw('eval'));
      later(37);
      await look(flaw('eval'));
      expect(gh.alerts).toHaveLength(2);
    });
  });
});
