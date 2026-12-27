import 'reflect-metadata';
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { INestApplication } from '@nestjs/common';
import { eq } from 'drizzle-orm';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/bootstrap.js';
import { loadConfig } from '../src/config.js';
import { DB, type Db } from '../src/db/db.module.js';
import { alerts, findings } from '../src/db/schema.js';
import { DomainsService } from '../src/domains/domains.service.js';
import { FindingsStore } from '../src/scans/findings-store.js';

const dir = mkdtempSync(join(tmpdir(), 'spar-domains-'));
const output = join(dir, 'output.ndjson');
const argsFile = join(dir, 'args');
const scanner = join(dir, 'spar-scan');
// Stands in for spar-scan: records its arguments and prints whatever the test put in output.ndjson.
writeFileSync(scanner, `#!/bin/sh\necho "$@" > '${argsFile}'\ncat '${output}'\n`);
chmodSync(scanner, 0o755);

const finding = (catalog_id: string, outcome: 'pass' | 'fail', severity = 'medium', extra: object = {}) =>
  JSON.stringify({
    kind: 'finding',
    check_id: catalog_id,
    finding: { catalog_id, outcome, severity, title: `${catalog_id} title`, subtitle: `${catalog_id} subtitle`, fix_prompt: '1. Fix it.', ...extra },
  });
const CHECKS = ['transport.hsts', 'exposure.env', 'leak.stripe-key', 'dns.spf', 'dns.caa', 'headers.csp'];
const end = (check_id: string, extra: object = {}) => JSON.stringify({ kind: 'check.end', check_id, ...extra });
/** A scan with the given finding lines, in which every check ends cleanly unless `ends` says otherwise. */
const scanOutput = (...lines: string[]) => scanOutputWith(lines, CHECKS.map((c) => end(c)));
const scanOutputWith = (lines: string[], ends: string[]) =>
  writeFileSync(output, [JSON.stringify({ kind: 'scan.start' }), ...lines, ...ends, JSON.stringify({ kind: 'scan.end' })].join('\n'));

describe('domains', () => {
  let app: INestApplication;
  let agent: ReturnType<typeof request.agent>;
  let domains: DomainsService;
  let txt: Record<string, string[][]> = {};
  let id: number;

  const issues = async (status = 'open') => (await agent.get(`/api/assets/${id}?status=${status}`).expect(200)).body.issues as { key: string; kind: string; severity: string; title: string }[];
  const checkNow = async () => {
    await agent.post(`/api/assets/${id}/scan`).send({}).expect(202);
    await domains.idle();
  };

  beforeAll(async () => {
    app = await createApp(
      {
        ...loadConfig({
          SPAR_URL: 'https://spar.example.com',
          SPAR_SECRET_KEY: 'x'.repeat(64),
          SPAR_SETUP_TOKEN: 'setup-token-for-tests',
          DATABASE_PATH: join(dir, 'spar.db'),
          SPAR_WEB_DIST: '/nonexistent',
          SPAR_SCANNER_BIN: scanner,
          SPAR_DOMAIN_CHECK_HOURS: '0',
          SPAR_DNS_SERVER: '9.9.9.9:53',
        }),
        secureCookies: false,
        pollIntervalMs: 0,
      },
      ['error'],
    );
    await app.init();
    domains = app.get(DomainsService);
    domains.lookupTxt = async (name) => (txt[name] ?? []).map((chunks) => chunks.join(''));
    agent = request.agent(app.getHttpServer());
    await agent.post('/api/setup').send({ token: 'setup-token-for-tests', email: 'admin@acme.dev', password: 'long enough password' }).expect(201);
  });

  afterAll(() => app?.close());

  it('adds a domain from a pasted URL, into a project', async () => {
    const project = (await agent.post('/api/projects').send({ name: 'Shop' }).expect(201)).body;
    id = (await agent.post('/api/domains').send({ hostname: ' https://Shop.Example.com/login?x=1 ', projectId: project.id }).expect(201)).body.id;
    const page = (await agent.get(`/api/assets/${id}`).expect(200)).body;
    expect(page.asset).toMatchObject({ type: 'domain', name: 'shop.example.com', projects: [{ name: 'Shop' }] });
    expect(page.domain).toMatchObject({ hostname: 'shop.example.com', verified: false, record: { name: '_spar.shop.example.com' } });
    expect(page.domain.record.value).toMatch(/^spar-verification=[0-9a-f]{32}$/);

    await agent.post('/api/domains').send({ hostname: 'shop.example.com' }).expect(409);
    await agent.post('/api/domains').send({ hostname: 'not a domain' }).expect(400);
    await agent.post('/api/domains').send({ hostname: '10.0.0.1' }).expect(400);
  });

  it('checks nothing until the TXT record proves control', async () => {
    scanOutput(finding('transport.hsts', 'fail'));
    await agent.post(`/api/assets/${id}/scan`).send({}).expect(400);
    expect((await agent.post(`/api/domains/${id}/verify`).send({}).expect(200)).body).toEqual({ verified: false, found: [] });
    expect(await issues()).toEqual([]);
  });

  it('verifies, then checks right away: failed checks become issues, passes and optional hardening do not', async () => {
    scanOutput(
      finding('transport.hsts', 'fail', 'medium'),
      finding('exposure.env', 'fail', 'critical'),
      finding('leak.stripe-key', 'fail', 'high', { fingerprint: 'sk_l…abcd' }),
      finding('leak.stripe-key', 'fail', 'high', { fingerprint: 'sk_l…wxyz' }),
      finding('dns.spf', 'fail', 'info'),
      finding('dns.caa', 'fail', 'low', { tags: ['extra-hardening'] }),
      finding('headers.csp', 'pass', 'info'),
      'not json',
    );
    const { record } = (await agent.get(`/api/assets/${id}`)).body.domain;
    txt = { [record.name]: [['unrelated'], [record.value.slice(0, 10), record.value.slice(10)]] }; // TXT values may come in chunks
    expect((await agent.post(`/api/domains/${id}/verify`).send({}).expect(200)).body.verified).toBe(true);
    await domains.idle();

    expect(readFileSync(argsFile, 'utf8').trim()).toBe('--page-crawl-limit -1 --dns-server 9.9.9.9:53 shop.example.com');
    const open = await issues();
    expect(open.map((i) => [i.severity, i.kind, i.title])).toEqual([
      ['critical', 'web', 'exposure.env title'],
      ['high', 'web', 'leak.stripe-key title'],
      ['high', 'web', 'leak.stripe-key title'],
      ['medium', 'tls', 'transport.hsts title'],
      ['low', 'dns', 'dns.spf title'],
    ]);
    const page = (await agent.get(`/api/assets/${id}`)).body;
    expect(page.domain).toMatchObject({ verified: true, record: null, lastError: null });
    expect(page.domain.lastCheckedAt).toBeTruthy();

    const shop = (await agent.get('/api/projects').expect(200)).body.projects[0];
    expect(shop.openIssues).toEqual({ critical: 1, high: 2, medium: 1, low: 1 });
    expect(shop.assets[0]).toMatchObject({ type: 'domain', domain: { verified: true, lastError: null } });
  });

  it('says a check is running until it is done, and a second request joins it', async () => {
    const scanning = async () => (await agent.get(`/api/assets/${id}`).expect(200)).body.scanning;
    expect(await scanning()).toBe(false);
    const lookup = domains.lookupTxt;
    let started = 0;
    let finish = () => {};
    const held = new Promise<void>((resolve) => (finish = resolve));
    domains.lookupTxt = async (...args) => {
      started++;
      await held;
      return lookup(...args);
    };
    await agent.post(`/api/assets/${id}/scan`).send({}).expect(202);
    expect(await scanning()).toBe(true);
    await agent.post(`/api/assets/${id}/scan`).send({}).expect(202);
    finish();
    await domains.idle();
    expect(started).toBe(1);
    expect(await scanning()).toBe(false);
    domains.lookupTxt = lookup;
  });

  it('keeps the favicon the check found, serves it safely, and drops it when the site has none', async () => {
    const svg = '<svg xmlns="http://www.w3.org/2000/svg"/>';
    const same = [finding('exposure.env', 'fail', 'critical'), finding('leak.stripe-key', 'fail', 'high', { fingerprint: 'sk_l…abcd' }), finding('leak.stripe-key', 'fail', 'high', { fingerprint: 'sk_l…wxyz' }), finding('transport.hsts', 'fail'), finding('dns.spf', 'fail', 'info')];
    const icon = (content_type: string) => JSON.stringify({ kind: 'site.icon', icon: { content_type, data: Buffer.from(svg).toString('base64') } });
    const version = async () => (await agent.get('/api/projects').expect(200)).body.projects[0].assets[0].icon;

    scanOutput(icon('image/svg+xml'), ...same);
    await checkNow();
    expect(await version()).toMatch(/^[0-9a-f]{12}$/);
    const res = await agent.get(`/api/domains/${id}/icon`).expect(200);
    expect(res.headers['content-type']).toBe('image/svg+xml');
    expect(res.headers['content-security-policy']).toContain('sandbox');
    expect(res.body.toString()).toBe(svg);
    await request(app.getHttpServer()).get(`/api/domains/${id}/icon`).expect(401);

    scanOutput(icon('text/html'), ...same);
    await checkNow();
    expect(await version()).toBeNull();
    await agent.get(`/api/domains/${id}/icon`).expect(404);
  });

  it('marks what the next check no longer finds as fixed, and keeps ignored issues ignored', async () => {
    const hsts = (await issues()).find((i) => i.title === 'transport.hsts title')!;
    await agent.post(`/api/assets/${id}/issues/ignore`).send({ key: hsts.key, reason: 'behind a proxy that adds it' }).expect(201);
    scanOutput(finding('transport.hsts', 'fail'), finding('leak.stripe-key', 'fail', 'high', { fingerprint: 'sk_l…abcd' }));
    await checkNow();
    expect((await issues()).map((i) => i.title)).toEqual(['leak.stripe-key title']);
    expect((await issues('fixed')).map((i) => i.title).sort()).toEqual(['dns.spf title', 'exposure.env title', 'leak.stripe-key title']);
    expect((await issues('ignored')).map((i) => i.title)).toEqual(['transport.hsts title']);
  });

  it('keeps the issues of a check that errored, was skipped or emitted something unreadable', async () => {
    scanOutput(finding('leak.stripe-key', 'fail', 'high', { fingerprint: 'sk_l…abcd' }), finding('dns.spf', 'fail', 'low'), finding('exposure.env', 'fail', 'critical'));
    await checkNow();
    expect((await issues()).length).toBe(3);
    scanOutputWith(
      [JSON.stringify({ kind: 'error', check_id: 'dns.spf', err: 'timeout' }), JSON.stringify({ kind: 'finding', check_id: 'exposure.env', finding: { catalog_id: 'exposure.env' } })],
      [end('dns.spf'), end('exposure.env'), end('leak.stripe-key', { skipped: true }), end('transport.hsts')],
    );
    await checkNow();
    expect((await issues()).map((i) => i.title).sort()).toEqual(['dns.spf title', 'exposure.env title', 'leak.stripe-key title']);
    scanOutput(finding('leak.stripe-key', 'fail', 'high', { fingerprint: 'sk_l…abcd' }));
    await checkNow();
    expect((await issues()).map((i) => i.title)).toEqual(['leak.stripe-key title']);
  });

  it('takes what a check found before it was cut short, and closes nothing it could not look at', async () => {
    const key = (fingerprint: string) => finding('leak.stripe-key', 'fail', 'high', { fingerprint });
    scanOutputWith([key('sk_l…wxyz')], [end('leak.stripe-key', { skipped: true, skip_reason: 'no usable answer from https://shop.example.com/app.js' })]);
    await checkNow();
    expect((await issues()).length).toBe(2); // the known key, and the new one
    scanOutput(key('sk_l…abcd'));
    await checkNow();
    expect((await issues()).length).toBe(1);
  });

  it('takes a takeover found on a site that is down, and leaves the issues of the checks that did not run', async () => {
    const takeover = 'exposure.subdomain-takeover';
    scanOutputWith([finding(takeover, 'fail', 'critical')], [end(takeover)]);
    await checkNow();
    expect((await issues()).map((i) => i.title)).toEqual([`${takeover} title`, 'leak.stripe-key title']);
    scanOutputWith([], [end(takeover)]);
    await checkNow();
    expect((await issues()).map((i) => i.title)).toEqual(['leak.stripe-key title']);
  });

  it('stops checking a domain whose TXT record is gone', async () => {
    const saved = txt;
    txt = {};
    scanOutput();
    await checkNow();
    expect((await issues()).map((i) => i.title)).toEqual(['leak.stripe-key title']);
    expect((await agent.get(`/api/assets/${id}`)).body.domain.lastError).toMatch(/TXT record _spar\.shop\.example\.com is gone/);
    txt = saved;
  });

  it('changes nothing when the site could not be checked, and says why', async () => {
    scanOutput(finding('scan.unreachable', 'fail', 'high', { subtitle: 'Could not connect to shop.example.com' }));
    await checkNow();
    expect((await issues()).map((i) => i.title)).toEqual(['leak.stripe-key title']);
    expect((await agent.get(`/api/assets/${id}`)).body.domain.lastError).toBe('Could not connect to shop.example.com');

    writeFileSync(output, finding('transport.hsts', 'fail')); // cut off: no scan.end
    await checkNow();
    expect((await issues()).map((i) => i.title)).toEqual(['leak.stripe-key title']);
    expect((await agent.get(`/api/assets/${id}`)).body.domain.lastError).toBe('The check stopped before it finished.');
  });

  it('removes a domain with its findings', async () => {
    await agent.delete(`/api/domains/${id}`).send({}).expect(200);
    await agent.get(`/api/assets/${id}`).expect(404);
    expect((await agent.get('/api/projects')).body.projects[0]).toMatchObject({ assets: [], openIssues: {} });
  });

  it('takes what a check finds on its first try as the baseline, and what it finds after a failed one as news', async () => {
    const unread = { skipped: true, incomplete: true };
    const key = (fingerprint: string) => finding('leak.stripe-key', 'fail', 'critical', { fingerprint });
    const alerted = () => Object.fromEntries(app.get<Db>(DB).select().from(alerts).where(eq(alerts.assetId, id)).all().map((a) => [a.fingerprint, a.baseline ? 'baseline' : 'news']));

    // A scan that could not look at the site at all was nobody's first try.
    scanOutput(finding('scan.unreachable', 'fail', 'high'));
    id = (await agent.post('/api/domains').send({ hostname: 'blog.example.com' }).expect(201)).body.id;
    const { record } = (await agent.get(`/api/assets/${id}`)).body.domain;
    txt = { [record.name]: [[record.value]] };
    await agent.post(`/api/domains/${id}/verify`).send({}).expect(200);
    await domains.idle();
    scanOutputWith([key('sk_l…abcd'), finding('headers.csp', 'fail', 'critical')], [end('leak.stripe-key', unread), end('headers.csp'), end('exposure.env', unread), end('transport.hsts', { skipped: true })]);
    await checkNow();
    expect(alerted()).toEqual({ 'leak.stripe-key:sk_l…abcd': 'baseline', 'headers.csp': 'baseline' });

    scanOutput(key('sk_l…abcd'), key('sk_l…wxyz'), finding('headers.csp', 'fail', 'critical'), finding('exposure.env', 'fail', 'critical'), finding('transport.hsts', 'fail', 'critical'), finding('dns.spf', 'fail', 'critical'));
    await checkNow();
    expect(alerted()).toEqual({
      'leak.stripe-key:sk_l…abcd': 'baseline',
      'leak.stripe-key:sk_l…wxyz': 'news',
      'headers.csp': 'baseline',
      'exposure.env': 'news',
      'transport.hsts': 'news',
      'dns.spf': 'baseline', // never tried before, like a check that a new version of spar adds
    });
  });

  it('says which checks got no answer, and which open issues wait for one', async () => {
    const reason = 'no usable answer from /.env';
    const page = async () => (await agent.get(`/api/assets/${id}`).expect(200)).body;
    const unchecked = async () => Object.fromEntries((await page()).issues.map((i: { title: string; unchecked: string | null }) => [i.title, i.unchecked]));
    const listed = async () => (await agent.get('/api/projects').expect(200)).body.unassigned.assets.find((a: { id: number }) => a.id === id).domain;

    scanOutput(finding('exposure.env', 'fail', 'critical'), finding('dns.spf', 'fail'));
    await checkNow();
    expect((await page()).domain.incomplete).toEqual([]);
    // Times are kept in seconds, and this test takes less than one.
    app.get<Db>(DB).update(findings).set({ lastSeenAt: new Date(0) }).where(eq(findings.assetId, id)).run();

    scanOutputWith(
      [finding('dns.spf', 'fail'), JSON.stringify({ kind: 'error', check_id: 'headers.csp', err: 'boom' })],
      [
        end('exposure.env', { check_name: '/.env file', skipped: true, incomplete: true, skip_reason: reason }),
        end('dns.spf', { check_name: 'SPF', skipped: true, incomplete: true, skip_reason: 'partly' }),
        end('headers.csp'),
        end('transport.hsts', { check_name: 'HSTS', skipped: true, skip_reason: 'the site has no https' }),
        end('leak.stripe-key', { skipped: true }), // as a scanner from before `incomplete` says it
        end('dns.caa', { check_name: 'DNS CAA', skipped: true, incomplete: true, skip_reason: 'never an issue' }),
      ],
    );
    await checkNow();
    expect((await page()).domain.incomplete).toEqual([
      { check: 'exposure.env', name: '/.env file', reason },
      { check: 'headers.csp', name: 'headers.csp', reason: 'the check failed' },
      { check: 'dns.spf', name: 'SPF', reason: 'partly' },
    ]);
    expect(await listed()).toMatchObject({ incomplete: 3 });
    expect(await unchecked()).toEqual({ 'exposure.env title': reason, 'dns.spf title': null }); // SPF was seen again

    scanOutput(finding('scan.unreachable', 'fail', 'high'));
    await checkNow();
    expect((await page()).domain.incomplete).toEqual([]); // lastError says it all
    scanOutput(finding('dns.spf', 'fail'));
    await checkNow();
    expect(await listed()).toMatchObject({ incomplete: 0 });
    expect(await unchecked()).toEqual({ 'dns.spf title': null });
  });

  it('leaves a repository tool its baseline, though it failed on the first scan', () => {
    const store = app.get(FindingsStore);
    const old = { fingerprint: 'trivy:old', issueKey: 'single:trivy:old', kind: 'code', tool: 'trivy', ruleId: 'old', title: 'Old', severity: 'critical', file: null, line: null, vulnerabilityId: null, details: {} } as const;
    store.apply(id, { completed: [], failed: ['trivy'], findings: [] }, new Date(), null);
    expect(store.apply(id, { completed: ['trivy'], failed: [], findings: [old] }, new Date(), null).baseline).toEqual(['trivy:old']);
  });
});
