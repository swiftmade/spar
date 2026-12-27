import 'reflect-metadata';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { INestApplication } from '@nestjs/common';
import Database from 'better-sqlite3';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { AlertsService } from '../src/alerts/alerts.service.js';
import { createApp } from '../src/bootstrap.js';
import { loadConfig } from '../src/config.js';
import { FindingsStore } from '../src/scans/findings-store.js';
import { HISTORY_TOOL, type NormalizedFinding, type ScanResults } from '../src/scans/results.js';

const HOUR = 3600_000;

const secret = (name: string, file = 'config/app.env'): NormalizedFinding => ({
  fingerprint: `secret:generic-api-key:${name}`, issueKey: `single:secret:generic-api-key:${name}`, kind: 'secret', tool: 'gitleaks', ruleId: 'generic-api-key', title: name, severity: 'high', file, line: 1, vulnerabilityId: null, details: { locations: [{ file, line: 1 }] },
});

/** As results.ts reads it from the action's gitleaks-history.json. */
const old = (name: string, ...files: string[]): NormalizedFinding => ({
  ...secret(name, files[0] ?? 'old/app.env'),
  tool: HISTORY_TOOL,
  details: { locations: (files.length ? files : ['old/app.env']).map((file) => ({ file, line: 1 })), history: { commit: 'c'.repeat(40), date: '2024-01-02T03:04:05Z' } },
});

describe('leaked secrets', () => {
  let app: INestApplication;
  let agent: ReturnType<typeof request.agent>;
  let db: Database.Database;
  let id = 0;
  let clock = 0;

  /** One scan of the default branch, each an hour after the one before. */
  const scan = (found: NormalizedFinding[], extra: Partial<ScanResults> = {}) =>
    app.get(FindingsStore).apply(id, { completed: ['gitleaks'], failed: [], findings: found, ...extra }, new Date(Date.now() + ++clock * HOUR), null);
  /** One that looked through git history too, as the weekly one does. */
  const fullScan = (found: NormalizedFinding[], history: NormalizedFinding[]) => scan(found, { completed: ['gitleaks', HISTORY_TOOL], history });
  const list = async (status: string) => (await agent.get(`/api/assets/${id}?status=${status}`).expect(200)).body.issues.flatMap((i: { findings: unknown[] }) => i.findings) as Array<{ title: string; goneAt: string | null; reopenedAt: string | null; markedFixedAt: string | null; ignoredReason: string | null; tool: string; file: string | null; details: Record<string, unknown> }>;
  const titles = async (status: string) => (await list(status)).map((f) => f.title).sort();
  const decide = (action: string, name: string, extra = {}) => agent.post('/api/issues').send({ action, issues: [{ assetId: id, key: secret(name).issueKey }], ...extra }).expect(200, { changed: 1 });

  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), 'spar-secrets-'));
    app = await createApp(
      {
        ...loadConfig({ SPAR_URL: 'https://spar.example.com', SPAR_SECRET_KEY: 'x'.repeat(64), SPAR_SETUP_TOKEN: 'setup-token-for-tests', DATABASE_PATH: join(dir, 'spar.db'), SPAR_WEB_DIST: '/nonexistent', SPAR_VULNERABILITY_INTEL: 'off', SPAR_DOMAIN_CHECK_HOURS: '0' }),
        secureCookies: false,
        pollIntervalMs: 0,
      },
      ['error'],
    );
    await app.init();
    agent = request.agent(app.getHttpServer());
    await agent.post('/api/setup').send({ token: 'setup-token-for-tests', email: 'admin@acme.dev', password: 'long enough password' }).expect(201);
    db = new Database(join(dir, 'spar.db'));
  });
  afterAll(async () => {
    db?.close();
    await app?.close();
  });
  beforeEach(() => {
    db.prepare('delete from assets').run();
    id = Number(db.prepare("insert into assets (type, name) values ('repository', 'acme/keys')").run().lastInsertRowid);
  });

  describe('removed from the code', () => {
    it('stay open, and say since when they are gone', async () => {
      scan([secret('a')]);
      expect((await list('open'))[0].goneAt).toBeNull();
      scan([]);
      const [gone] = await list('open');
      expect(gone).toMatchObject({ title: 'a', goneAt: expect.any(String) });
      scan([]);
      expect((await list('open'))[0].goneAt).toBe(gone.goneAt); // since the first scan that missed it
      expect(await list('fixed')).toEqual([]);
      expect((await agent.get('/api/overview').expect(200)).body).toMatchObject({ open: 1, week: { fixed: 0 } });
    });

    it('are not gone when gitleaks did not complete', async () => {
      scan([secret('a')]);
      scan([], { completed: ['trivy'], failed: ['gitleaks'] });
      expect((await list('open'))[0].goneAt).toBeNull();
    });

    it('are no longer gone once they are back in the code', async () => {
      scan([secret('a')]);
      scan([]);
      scan([secret('a')]);
      expect((await list('open'))[0]).toMatchObject({ goneAt: null, reopenedAt: null });
    });

    it('close when a person says so, and open again only if they are back in the code', async () => {
      scan([secret('a')]);
      scan([]);
      await decide('fixed', 'a', { note: 'Rotated' });
      scan([]);
      expect(await list('open')).toEqual([]);
      expect((await list('fixed'))[0]).toMatchObject({ title: 'a', markedFixedAt: expect.any(String) }); // still only their word
      scan([secret('a')]);
      expect((await list('open'))[0]).toMatchObject({ title: 'a', goneAt: null, reopenedAt: expect.any(String) });
    });

    it('can be reopened when that was a mistake, however many scans later', async () => {
      scan([secret('a')]);
      await decide('fixed', 'a');
      scan([]);
      scan([]);
      await decide('reopen', 'a');
      expect(await list('open')).toMatchObject([{ title: 'a', goneAt: expect.any(String), markedFixedAt: null, reopenedAt: null }]);
    });

    it('are still gone after taking back that decision', async () => {
      scan([secret('a')]);
      scan([]);
      const { goneAt } = (await list('open'))[0];
      await decide('fixed', 'a');
      await decide('reopen', 'a');
      expect((await list('open'))[0].goneAt).toBe(goneAt);
    });

    it('stay ignored, and are known to be gone when the ignoring ends', async () => {
      scan([secret('a')]);
      await decide('ignore', 'a', { reason: 'A test account' });
      scan([]);
      expect((await list('ignored'))[0]).toMatchObject({ ignoredReason: 'A test account', goneAt: expect.any(String) });
      await decide('reopen', 'a');
      expect((await list('open'))[0].goneAt).toEqual(expect.any(String));
    });

  });

  describe('closed by an earlier version of spar', () => {
    /** As that version left a secret it no longer saw, or one marked fixed that a scan then confirmed. */
    const closed = (note: string | null = null) => {
      scan([secret('a')]);
      db.prepare("update findings set status = 'fixed', fixed_at = 1, fixed_note = ?").run(note);
    };

    it('stay fixed as long as nobody finds them', async () => {
      closed();
      fullScan([], []);
      expect((await list('fixed'))[0]).toMatchObject({ title: 'a', goneAt: null });
    });

    it('open again when they are in git history, once, and did not come back', async () => {
      closed();
      const applied = fullScan([], [old('a', 'src/pay.ts')]);
      expect(await list('open')).toMatchObject([{ title: 'a', tool: HISTORY_TOOL, file: 'src/pay.ts', goneAt: expect.any(String), fixedAt: null, reopenedAt: null, details: { history: { commit: 'c'.repeat(40) } } }]);
      await app.get(AlertsService).afterApply(id, applied);
      expect(db.prepare('select count(*) n from alerts').get()).toEqual({ n: 0 });
      await decide('fixed', 'a');
      fullScan([], [old('a', 'src/pay.ts')]);
      fullScan([], [old('a', 'src/pay.ts')]);
      expect(await titles('fixed')).toEqual(['a']);
    });

    it('stay fixed when a note shows that a person did it', async () => {
      closed('Rotated');
      fullScan([], [old('a')]);
      expect(await titles('fixed')).toEqual(['a']);
    });

    it('are ignored when a rule covers them', async () => {
      scan([secret('b', 'old/keys.env')]);
      await decide('ignore', 'b', { reason: 'Fake keys', scope: 'file' });
      scan([secret('a')]);
      db.prepare("update findings set status = 'fixed', fixed_at = 1 where title = 'a'").run();
      fullScan([], [old('a', 'old/keys.env')]);
      expect(await titles('ignored')).toEqual(['a', 'b']);
    });
  });

  describe('in git history', () => {
    const isNew = async () => (await agent.get(`/api/assets/${id}`).expect(200)).body.issues.map((i: { title: string; isNew: boolean }) => [i.title, i.isNew]);

    it('are found when they are nowhere else, and are no news the first time', async () => {
      scan([]);
      expect(fullScan([], [old('a')]).baseline).toEqual([old('a').fingerprint]);
      expect((await list('open'))[0]).toMatchObject({ title: 'a', tool: HISTORY_TOOL, goneAt: expect.any(String), details: { history: { commit: 'c'.repeat(40) } } });
      expect(await isNew()).toEqual([['a', false]]);
      expect(fullScan([], [old('a'), old('b')]).baseline).toEqual([]);
      expect(await isNew()).toEqual([['a', false], ['b', true]]);
    });

    it('are one finding when they are in the code too', async () => {
      fullScan([secret('a')], [old('a')]);
      expect(await list('open')).toMatchObject([{ tool: 'gitleaks', goneAt: null, details: { locations: [{ file: 'config/app.env' }] } }]);
    });

    it('say where they were once they are gone from the code, and forget it when they are back', async () => {
      scan([secret('a')]);
      scan([]);
      const { goneAt } = (await list('open'))[0];
      fullScan([], [old('a', 'config/app.env', 'src/app.ts')]);
      expect(await list('open')).toMatchObject([{ goneAt, details: { history: { date: '2024-01-02T03:04:05Z' }, locations: [{ file: 'config/app.env' }, { file: 'src/app.ts' }] } }]);
      scan([]); // a push, which does not look at history, changes nothing
      expect((await list('open'))[0].details.history).toBeDefined();
      scan([secret('a')]);
      expect(await list('open')).toMatchObject([{ goneAt: null, details: secret('a').details }]);
    });

    it('stay fixed or ignored there, as a rotated secret never leaves it', async () => {
      fullScan([], [old('a'), old('b')]);
      await decide('fixed', 'a');
      await decide('ignore', 'b', { reason: 'Never worked' });
      fullScan([], [old('a'), old('b')]);
      fullScan([], [old('a'), old('b')]);
      expect(await titles('open')).toEqual([]);
      expect(await list('fixed')).toMatchObject([{ title: 'a', markedFixedAt: expect.any(String) }]);
      expect(await list('ignored')).toMatchObject([{ title: 'b', ignoredReason: 'Never worked' }]);
      scan([secret('a'), secret('b')]);
      expect(await list('open')).toMatchObject([{ title: 'a', tool: 'gitleaks', goneAt: null, reopenedAt: expect.any(String) }]);
      expect(await titles('ignored')).toEqual(['b']);
    });

    it('say nothing about what is in the code now when that look is an older one', async () => {
      scan([secret('a'), secret('b')]);
      scan([secret('b')]);
      const [a, b] = await list('open');
      scan([], { completed: [HISTORY_TOOL], history: [old('a', 'src/a.ts'), old('b', 'src/b.ts'), old('c')] });
      expect(await list('open')).toMatchObject([
        { title: 'a', goneAt: a.goneAt, details: { history: { commit: 'c'.repeat(40) }, locations: [{ file: 'src/a.ts' }] } },
        { title: 'b', goneAt: null, file: b.file, details: b.details },
        { title: 'c', goneAt: expect.any(String) },
      ]);
    });

    it('stay open when history no longer has them: rewriting it does not rotate anything', async () => {
      fullScan([], [old('a')]);
      fullScan([], []);
      expect(await titles('open')).toEqual(['a']);
    });

    it('are ignored by a rule, and put aside in tests, only judged by every place they ever were', async () => {
      scan([secret('a', 'tests/keys.env')]);
      await decide('ignore', 'a', { reason: 'Fake keys', scope: 'file' });
      fullScan([secret('a', 'tests/keys.env')], [old('b', 'tests/keys.env'), old('c', 'tests/other.env'), old('d', 'tests/more.env', 'src/app.ts')]);
      expect(await titles('ignored')).toEqual(['a', 'b']);
      expect(await titles('auto')).toEqual(['c']);
      expect(await titles('open')).toEqual(['d']);
    });
  });

  describe('only in tests now', () => {
    const inTests = secret('a', 'tests/keys.env');
    const inBoth: NormalizedFinding = { ...inTests, details: { locations: [{ file: 'src/pay.ts', line: 1 }, { file: 'tests/keys.env', line: 1 }] } };
    const total = async () => (await agent.get('/api/overview').expect(200)).body.open;

    it('are put aside when they were never anywhere else', async () => {
      fullScan([inTests], [old('a', 'tests/keys.env', 'tests/more.env')]);
      scan([inTests]);
      expect(await titles('auto')).toEqual(['a']);
      expect(await total()).toBe(0);
    });

    it('stay open when the copy in the app was deleted', async () => {
      scan([inBoth]);
      scan([inTests]);
      scan([inTests]);
      expect(await titles('open')).toEqual(['a']);
      expect(await total()).toBe(1);
      scan([]);
      expect(await titles('open')).toEqual(['a']);
    });

    it('stay open when they were in more places than spar keeps', async () => {
      const files = Array.from({ length: 20 }, (_, i) => ({ file: `tests/${i}.env`, line: 1 }));
      scan([{ ...inTests, details: { locations: files } }]);
      scan([inTests]);
      expect(await titles('open')).toEqual(['a']);
    });

    it('stay open when that copy was found before spar kept track of it', async () => {
      scan([inBoth]);
      db.prepare('update findings set seen_outside_tests = null').run();
      scan([inTests]);
      expect(await titles('open')).toEqual(['a']);
    });

    it('are open once git history shows a copy in the app, new or known', async () => {
      const history = [old('a', 'src/pay.ts', 'tests/keys.env'), old('b', 'src/pay.ts', 'tests/keys.env')];
      scan([inTests]);
      expect(await titles('auto')).toEqual(['a']);
      fullScan([inTests, secret('b', 'tests/keys.env')], history);
      scan([inTests, secret('b', 'tests/keys.env')]);
      expect(await list('open')).toMatchObject([{ title: 'a', goneAt: null, details: inTests.details }, { title: 'b', goneAt: null }]);
    });

    it('stay ignored or open when a person said so', async () => {
      scan([inBoth, secret('b', 'tests/keys.env')]);
      await decide('ignore', 'a', { reason: 'A test account' });
      await decide('keep', 'b', { keep: true });
      scan([inTests, secret('b', 'tests/keys.env')]);
      expect(await titles('ignored')).toEqual(['a']);
      expect(await titles('open')).toEqual(['b']);
    });
  });
});
