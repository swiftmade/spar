import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import Database from 'better-sqlite3';
import { drizzle } from 'drizzle-orm/better-sqlite3';
import { migrate } from 'drizzle-orm/better-sqlite3/migrator';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { openDb } from './db.module.js';

const MIGRATIONS = resolve(import.meta.dirname, '../../drizzle');

describe('mask_stored_secrets', () => {
  let dir: string;
  let sqlite: Database.Database;

  /** A database as it was before the migration. */
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'spar-migrations-'));
    cpSync(MIGRATIONS, dir, { recursive: true });
    const file = join(dir, 'meta/_journal.json');
    const journal = JSON.parse(readFileSync(file, 'utf8')) as { entries: Array<{ tag: string }> };
    journal.entries = journal.entries.slice(0, journal.entries.findIndex((e) => e.tag.endsWith('_mask_stored_secrets')));
    writeFileSync(file, JSON.stringify(journal));
    sqlite = new Database(':memory:');
    migrate(drizzle(sqlite), { migrationsFolder: dir });
    sqlite.prepare("insert into assets (id, type, name) values (1, 'domain', 'shop.example')").run();
  });
  afterEach(() => {
    sqlite.close();
    rmSync(dir, { recursive: true });
  });

  const upgrade = () => migrate(drizzle(sqlite), { migrationsFolder: MIGRATIONS });
  const add = (rule: string, details: object, { tool = `spar-scan:${rule}`, status = 'fixed' } = {}) =>
    Number(
      sqlite
        .prepare("insert into findings (asset_id, fingerprint, issue_key, kind, tool, rule_id, title, severity, details, status, first_seen_at, last_seen_at) values (1, ?, ?, 'web', ?, ?, 'x', 'high', ?, ?, 1, 1)")
        .run(rule, `single:${rule}`, tool, rule, JSON.stringify(details), status).lastInsertRowid,
    );
  const row = (id: number) => sqlite.prepare('select * from findings where id = ?').get(id) as { details: string; fingerprint: string; issue_key: string; status: string };
  const details = (id: number) => JSON.parse(row(id).details) as Record<string, any>;

  it('takes a stored preview out of the evidence and every text made from it', () => {
    const preview = 'APP=x DB_PASSWORD="fa\\ke1" K=\'fake2\' 漢🔑 \uFFFD <b>&fake3 ';
    const id = add('exposure.env', {
      message: `m ${preview} m`,
      why: `returned:\n\n    ${preview}\n\nRotate it.`,
      fix: `f ${preview}`,
      aiPrompt: `- Body preview: ${preview}\n- again ${preview}\n## Goal`,
      category: 'Exposure',
      evidence: { Host: 'shop.example', Status: 200, BodyPreview: preview },
    });
    upgrade();
    expect(row(id).details).not.toContain('fa\\\\ke1');
    expect(row(id).details).not.toMatch(/fake|DB_PASSWORD/);
    const d = details(id);
    expect(d).toMatchObject({ category: 'Exposure', evidence: { Host: 'shop.example', Status: 200 } });
    expect(d.why).toMatch(/^returned:\n\n {4}\[removed.*\]\n\nRotate it\.$/);
    expect(d.aiPrompt).toMatch(/^- Body preview: \[removed.*\]\n- again \[removed.*\]\n## Goal$/);
    expect(row(id)).toMatchObject({ fingerprint: 'exposure.env', issue_key: 'single:exposure.env', status: 'fixed' });
  });

  it('cleans each of several hits, also when one starts like another', () => {
    const [a, b] = ['pass fake1', 'pass fake1 and fake2'];
    const id = add('joomla.config-backup', { why: `- ${a}\n- ${b}`, evidence: { Hits: [{ Path: '/a', BodyPreview: a }, { Path: '/b', BodyPreview: b }] } }, { status: 'open' });
    upgrade();
    expect(row(id).details).not.toContain('fake');
    expect(details(id).evidence.Hits.map((h: { Path: string }) => h.Path)).toEqual(['/a', '/b']);
    expect(details(id)).not.toHaveProperty('fix');
  });

  it('cleans what was around a leaked key, and cookies', () => {
    const leak = add('leak.stripe-key', { why: 'Context: `pw:"fake1"`', evidence: { Redacted: 'sk_l••••abcd', Context: 'pw:"fake1"' } });
    const cookie = add('transport.cookie-security', { why: 'session', evidence: { Issues: [{ Name: 'session', Raw: 'session=fake1; Path=/' }] } });
    upgrade();
    expect(row(leak).details + row(cookie).details).not.toContain('fake1');
    expect(details(leak).evidence.Redacted).toBe('sk_l••••abcd');
    expect(details(cookie).evidence.Issues[0].Name).toBe('session');
  });

  it('leaves other findings as they are', () => {
    const none = { message: 'm', evidence: { Host: 'shop.example' } };
    const ids = [add('transport.hsts', none), add('empty', { why: 'w', evidence: { BodyPreview: '' } }), add('semgrep.x', { why: 'x', evidence: { BodyPreview: 'x' } }, { tool: 'semgrep' }), add('bare', {})];
    const before = ids.map(row);
    upgrade();
    expect(ids.map(row)).toMatchObject(before); // later migrations may add columns
  });

  it('cleans what pentests kept', () => {
    const result = (r: object) => ({ key: 'k', template: 't', title: 'T', severity: 'high', at: 'https://shop.example/x?a=1', found: [], description: null, cves: ['CVE-1'], cvss: 9.8, request: "curl 'https://shop.example/x?a=1'", ...r });
    const results = [
      result({ found: ['fake1'], at: 'https://shop.example/x?token=fake2', request: "curl 'https://shop.example/x?token=fake2'" }),
      result({ severity: 'info', found: ['csp', 'Apache/2.4.49', 'sid=fake3', 'bob:fake4'], request: "curl -H 'Cookie: sid=fake5' 'https://shop.example/'" }),
    ];
    const insert = sqlite.prepare("insert into pentests (asset_id, hostname, started_by, results) values (1, 'shop.example', 'a@example.com', ?)");
    for (const r of [JSON.stringify(results), null, '[]']) insert.run(r);
    const issue = add('nuclei.t', { message: 'm', foundAt: 'https://shop.example/x?token=fake2', cwe: [] }, { tool: 'nuclei' });
    upgrade();
    const stored = (sqlite.prepare('select results from pentests order by id').all() as Array<{ results: string | null }>).map((p) => p.results && JSON.parse(p.results));
    expect(stored).toEqual([
      [result({ at: 'https://shop.example/x', request: null }), result({ severity: 'info', found: ['csp', 'Apache/2.4.49'], at: 'https://shop.example/x', request: null })],
      null,
      [],
    ]);
    expect(details(issue)).toEqual({ message: 'm', foundAt: 'https://shop.example/x', cwe: [] });
  });

  it('takes user names, passwords and queries out of the addresses of pentests, and drops every request', () => {
    const cases: Array<[at: string, clean: string]> = [
      ['https://bob:fake1@shop.example/', 'https://shop.example/'],
      ['https://bob:fa@ke1@shop.example/a?token=fake2', 'https://shop.example/a'],
      ['https://fake1@shop.example', 'https://shop.example'],
      ['https://shop.example/@fs/etc/passwd?raw', 'https://shop.example/@fs/etc/passwd'],
      ['https://shop.example/?email=bob@fake1.example/x', 'https://shop.example/'],
      ['shop.example:443', 'shop.example:443'],
      ['', ''],
    ];
    const requests = ["curl -H 'X-Api-Key: fake1' 'https://shop.example/'", "curl -H 'Private-Token: fake1' 'https://shop.example/'", "curl -d 'fake1' 'https://shop.example/'", "curl 'https://bob:fake1@shop.example/'"];
    sqlite
      .prepare("insert into pentests (asset_id, hostname, started_by, results) values (1, 'shop.example', 'a@example.com', ?)")
      .run(JSON.stringify(cases.map(([at], i) => ({ key: `k${i}`, severity: 'low', at, found: [], request: requests[i % requests.length] }))));
    const issues = cases.map(([foundAt], i) => add(`nuclei.${i}`, { foundAt }, { tool: 'nuclei' }));
    const none = add('nuclei.none', { message: 'm' }, { tool: 'nuclei' });
    upgrade();
    const [{ results }] = sqlite.prepare('select results from pentests').all() as Array<{ results: string }>;
    expect(JSON.parse(results)).toEqual(cases.map(([, at], i) => ({ key: `k${i}`, severity: 'low', at, found: [], request: null })));
    expect(issues.map((id) => details(id).foundAt)).toEqual(cases.map(([, clean]) => clean));
    expect(details(none)).toEqual({ message: 'm' });
  });

  it('leaves only the site of addresses that the scanner now masks, in the evidence and the texts', () => {
    const final = 'http://shop.example/in?token=fake1';
    const https = add('transport.https', { message: `redirects to \`${final}\``, why: `to \`${final}\` — plaintext`, evidence: { Host: 'shop.example', HTTPSFinalURL: final } });
    const urls = ['http://cam:fake1@cam.example/live', 'http://cam:fake1@cam.example/live/2', 'http://cdn.example/fake2/vue@3.js#fake3', 'HTTP://cdn.example?key=fake4'];
    const [a, b, c, d] = urls.map((URL) => ({ Tag: 'img', URL, Page: 'https://shop.example/about' }));
    const mixed = add('transport.mixed-content', { why: urls.map((u) => `- \`${u}\` (on \`https://shop.example/about\`)`).join('\n'), aiPrompt: urls.join('\n'), evidence: { Active: [a, b], Passive: [c, d] } });
    const probe = 'https://acme.supabase.example/rest/v1/?apikey=fake1';
    const supabase = add('supabase.open-schema', { message: `listed at ${probe}.`, evidence: { URL: probe, Hits: [{ ProjectURL: 'https://acme.supabase.example', Tables: ['users'], ProbeURL: probe }] } });
    const env = add('exposure.env', { message: 'https://shop.example/.env returns it', evidence: { URL: 'https://shop.example/.env' } });
    upgrade();
    for (const id of [https, mixed, supabase]) expect(row(id).details).not.toContain('fake');
    expect(details(https)).toMatchObject({ message: 'redirects to `http://shop.example/…`', evidence: { HTTPSFinalURL: 'http://shop.example/…' } });
    expect(details(mixed).evidence.Active[1]).toEqual({ Tag: 'img', URL: 'http://cam.example/…', Page: 'https://shop.example/about' });
    expect(details(mixed).aiPrompt).toBe('http://cam.example/…\nhttp://cam.example/…\nhttp://cdn.example/…\nHTTP://cdn.example/…');
    expect(details(supabase)).toMatchObject({ message: 'listed at https://acme.supabase.example/….', evidence: { Hits: [{ Tables: ['users'] }] } });
    expect(details(env).evidence.URL).toBe('https://shop.example/.env');
  });

  it('leaves nothing of it in the database file', () => {
    const file = join(dir, 'spar.db');
    sqlite.close();
    sqlite = new Database(file);
    sqlite.pragma('journal_mode = WAL');
    migrate(drizzle(sqlite), { migrationsFolder: dir });
    sqlite.prepare("insert into assets (id, type, name) values (1, 'domain', 'shop.example')").run();
    for (let i = 0; i < 200; i++) {
      const preview = `DB_PASSWORD=fakepw${i} `.repeat(20);
      add(`exposure.${i}`, { why: preview, aiPrompt: preview, evidence: { BodyPreview: preview } });
    }
    sqlite.close();
    expect(readFileSync(file).includes('fakepw')).toBe(true);
    const isInFiles = (text: string) => [file, `${file}-wal`].some((f) => existsSync(f) && readFileSync(f).includes(text));
    sqlite = openDb(file).$client;
    expect(isInFiles('fakepw')).toBe(false);
    // What goes later is overwritten as well.
    sqlite.prepare("insert into settings (key, value) values ('x', ?)").run(JSON.stringify('later1'.repeat(2000)));
    sqlite.prepare("delete from settings where key = 'x'").run();
    sqlite.close();
    expect(isInFiles('fakepw') || isInFiles('later1')).toBe(false);
    sqlite = new Database(file);
    expect(sqlite.prepare("select count(*) n from findings where details like '%[removed%'").get()).toEqual({ n: 200 });
  });

  it('starts when the file cannot be rewritten, and tries again the next time', () => {
    const file = join(dir, 'spar.db');
    const exec = vi.spyOn(Database.prototype, 'exec').mockImplementationOnce(() => {
      throw new Error('database or disk is full');
    });
    try {
      for (const version of [0, 1]) {
        sqlite.close();
        sqlite = openDb(file).$client;
        expect(sqlite.pragma('user_version', { simple: true })).toBe(version);
      }
    } finally {
      exec.mockRestore();
    }
  });
});
