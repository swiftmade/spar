import 'reflect-metadata';
import { createHmac } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { INestApplication } from '@nestjs/common';
import Database from 'better-sqlite3';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { createApp } from '../src/bootstrap.js';
import { type Config, loadConfig } from '../src/config.js';
import { expectedWorkflow, WORKFLOW_PATH } from '../src/github/setup-pr.js';
import { SyncService } from '../src/github/sync.service.js';
import { FakeGitHub } from './fake-github.js';

const SETUP_TOKEN = 'setup-token-for-tests';
const PASSWORD = 'long enough password';

describe('M1: deploy, set up, connect GitHub, open setup PRs', () => {
  const gh = new FakeGitHub();
  let app: INestApplication;
  let agent: ReturnType<typeof request.agent>;
  let config: Config;
  let sync: SyncService;

  const status = async () => (await agent.get('/api/github').expect(200)).body;
  const repo = async (name: string) =>
    (await status()).installations
      .flatMap((i: { repositories: unknown[] }) => i.repositories)
      .find((r: { fullName: string }) => r.fullName === `acme/${name}`);
  const prsFor = (name: string) => gh.prs.filter((p) => p.repo === `acme/${name}`);
  /** A full sync. Queued behind any background work, so awaiting it also waits for that. */
  const syncNow = () => sync.syncAll();
  const json = (method: 'post' | 'put' | 'delete', path: string, body: object = {}) => agent[method](path).send(body);

  beforeAll(async () => {
    await gh.start();
    gh.addRepo(101, 'api');
    const web = gh.addRepo(102, 'web');
    gh.addRepo(103, 'legacy', { archived: true });
    config = {
      ...loadConfig({
        SPAR_URL: 'https://spar.example.com',
        SPAR_SECRET_KEY: 'x'.repeat(64),
        SPAR_SETUP_TOKEN: SETUP_TOKEN,
        DATABASE_PATH: join(mkdtempSync(join(tmpdir(), 'spar-')), 'spar.db'),
        SPAR_ACTION_REF: 'acme/spar/action@v1',
        GITHUB_API_URL: gh.url,
        SPAR_WEB_DIST: '/nonexistent',
        SPAR_TIMEZONE: 'Europe/Amsterdam',
      }),
      secureCookies: false, // supertest talks plain http
      pollIntervalMs: 0,
    };
    // Already set up: the workflow spar would write is on the default branch.
    web.files[WORKFLOW_PATH] = expectedWorkflow(
      { id: 102, fullName: 'acme/web', defaultBranch: 'main' },
      { actionRef: config.actionRef, serverUrl: config.url, timeZone: config.timeZone },
    ).content;
    app = await createApp(config, ['error']);
    await app.init();
    sync = app.get(SyncService);
    sync.writePauseMs = 0;
    agent = request.agent(app.getHttpServer());
  });

  afterAll(async () => {
    await app?.close();
    await gh.stop();
  });

  describe('first-run setup', () => {
    it('reports that setup is needed, and everything else needs a session', async () => {
      expect((await agent.get('/api/session')).body).toEqual({ setupRequired: true, setupTokenConfigured: true, user: null });
      await agent.get('/api/github').expect(401);
    });

    it('refuses a wrong setup token and non-JSON requests, whatever the path’s case', async () => {
      await json('post', '/api/setup', { token: 'wrong', email: 'a@acme.dev', password: PASSWORD }).expect(403);
      await agent.post('/api/setup').type('form').send('token=' + SETUP_TOKEN).expect(415);
      await agent.post('/API/setup').type('form').send('token=' + SETUP_TOKEN).expect(415);
    });

    it('creates the admin once, and logs them in', async () => {
      const res = await json('post', '/api/setup', { token: SETUP_TOKEN, email: '  Admin@Acme.dev ', password: PASSWORD });
      expect(res.status).toBe(201);
      expect(res.body.user.email).toBe('admin@acme.dev');
      expect((await agent.get('/api/session')).body).toMatchObject({ setupRequired: false, user: { email: 'admin@acme.dev' } });
      await json('post', '/api/setup', { token: SETUP_TOKEN, email: 'b@acme.dev', password: PASSWORD }).expect(409);
    });

    it('logs out and back in', async () => {
      await json('post', '/api/logout').expect(204);
      await agent.get('/api/github').expect(401);
      await json('post', '/api/login', { email: 'admin@acme.dev', password: 'wrong password' }).expect(401);
      await json('post', '/api/login', { email: ' ADMIN@acme.dev  ', password: PASSWORD }).expect(201);
      await agent.get('/api/github').expect(200);
    });

    it('keeps the default body limit on everything but the webhook', async () => {
      await json('post', '/api/login', { email: 'a@acme.dev', password: 'x'.repeat(200_000) }).expect(413);
    });

    it('locks an email out after 10 failed logins', async () => {
      const attempt = (password: string) =>
        request(app.getHttpServer()).post('/api/login').send({ email: 'guess@acme.dev', password });
      for (let i = 0; i < 10; i++) await attempt('wrong').expect(401);
      await attempt('wrong').expect(429);
      // Case and spaces do not get around the lockout.
      await request(app.getHttpServer()).post('/api/login').send({ email: ' Guess@ACME.dev ', password: 'wrong' }).expect(429);
    });

    it('counts parallel guesses too', async () => {
      const attempt = () => request(app.getHttpServer()).post('/api/login').send({ email: 'burst@acme.dev', password: 'wrong' });
      const statuses = (await Promise.all(Array.from({ length: 30 }, attempt))).map((r) => r.status);
      expect(statuses.filter((s) => s === 401)).toHaveLength(10);
      expect(statuses.filter((s) => s === 429)).toHaveLength(20);
    });
  });

  describe('Claude key', () => {
    it('stores the key encrypted and only ever returns its last 4 characters', async () => {
      await json('put', '/api/settings/claude-key', { key: 'not-a-key' }).expect(400);
      const key = 'sk-ant-api03-' + 'a'.repeat(40) + 'WXYZ';
      const res = await json('put', '/api/settings/claude-key', { key }).expect(200);
      expect(res.body).toEqual({ claudeKey: { configured: true, last4: 'WXYZ' } });
      const raw = new Database(config.databasePath, { readonly: true }).prepare('select value from settings').all();
      expect(JSON.stringify(raw)).not.toContain('sk-ant');
    });
  });

  describe('connecting GitHub', () => {
    it('builds a manifest with webhook, permissions and redirect URLs pointing at SPAR_URL', async () => {
      const res = await agent.get('/api/github/manifest?org=acme').expect(200);
      expect(res.body.action).toMatch(/^https:\/\/github\.com\/organizations\/acme\/settings\/apps\/new\?state=[0-9a-f]{32}$/);
      expect(JSON.parse(res.body.manifest)).toMatchObject({
        url: 'https://spar.example.com',
        hook_attributes: { url: 'https://spar.example.com/api/github/webhook', active: true },
        redirect_url: 'https://spar.example.com/api/github/manifest/callback',
        setup_url: 'https://spar.example.com/api/github/installed',
        public: false,
        default_permissions: { contents: 'write', pull_requests: 'write', workflows: 'write' },
      });
      await agent.get('/api/github/manifest?org=bad/org').expect(400);
    });

    it('rejects a callback whose state does not match', async () => {
      await agent.get('/api/github/manifest').expect(200);
      const res = await agent.get('/api/github/manifest/callback?code=good-code&state=forged').expect(302);
      expect(res.headers.location).toMatch(/^\/\?github_error=/);
      expect((await status()).app).toBeNull();
    });

    it('stores the App encrypted and sends the user on to install it', async () => {
      const { action } = (await agent.get('/api/github/manifest').expect(200)).body;
      const state = new URL(action).searchParams.get('state');
      const res = await agent.get(`/api/github/manifest/callback?code=good-code&state=${state}`).expect(302);
      expect(res.headers.location).toBe('https://github.com/apps/spar-test/installations/new');
      expect((await status()).app).toMatchObject({
        name: 'spar-test',
        installUrl: 'https://github.com/apps/spar-test/installations/new',
        credentialsReadable: true,
      });
      const raw = JSON.stringify(new Database(config.databasePath, { readonly: true }).prepare('select * from github_app').all());
      expect(raw).not.toContain('PRIVATE KEY');
      expect(raw).not.toContain(gh.webhookSecret);
    });

    it('follows a rename of the App on GitHub, and still syncs when GitHub does not answer that question', async () => {
      gh.appSlug = 'acme-spar';
      await syncNow();
      const renamed = { name: 'acme-spar', htmlUrl: 'https://github.com/apps/acme-spar', installUrl: 'https://github.com/apps/acme-spar/installations/new', credentialsReadable: true };
      expect((await status()).app).toEqual(renamed);

      gh.appSlug = 'spar-test';
      gh.failures.push({ match: /^GET \/app$/, status: 500, message: 'down', times: 1 });
      await syncNow();
      expect((await status()).app).toEqual(renamed);
      await syncNow();
      expect((await status()).app.name).toBe('spar-test');
    });
  });

  describe('after the user installs the App on selected repositories', () => {
    it('never trusts the installation id in the URL, and throttles repeated requests', async () => {
      const before = gh.calls.length;
      await Promise.all(
        Array.from({ length: 20 }, (_, i) =>
          request(app.getHttpServer()).get(`/api/github/installed?installation_id=${900 + i}`).expect(302),
        ),
      );
      await sync.whenIdle();
      const calls = gh.calls.slice(before);
      expect(calls.filter((c) => c.startsWith('GET /app/installations/9'))).toEqual([]);
      expect(calls.filter((c) => c === 'GET /app/installations')).toHaveLength(1);
    });

    it('redirects at once, even without a spar session, and syncs in the background', async () => {
      const res = await request(app.getHttpServer()).get('/api/github/installed?installation_id=1&setup_action=install');
      expect(res.status).toBe(302);
      expect(res.headers.location).toBe('/?github_installed=1');
      await sync.whenIdle();

      const [inst] = (await status()).installations;
      expect(inst).toMatchObject({ account: 'acme', settingsUrl: 'https://github.com/organizations/acme/settings/installations/1' });
      // Three repositories, fetched across two pages.
      expect(inst.repositories.map((r: { fullName: string }) => r.fullName)).toEqual(['acme/api', 'acme/legacy', 'acme/web']);
    });

    it('opens a setup PR only where one is needed', async () => {
      expect(await repo('api')).toMatchObject({ setupStatus: 'pr_open', setupPrUrl: 'https://github.com/acme/api/pull/1' });
      expect(await repo('web')).toMatchObject({ setupStatus: 'installed' });
      expect(await repo('legacy')).toMatchObject({ setupStatus: 'pending', setupError: expect.stringContaining('archived') });
      expect(gh.prs).toHaveLength(1);
    });

    it('proposes a valid workflow that calls the spar action with this server', () => {
      const workflow = parse(gh.prs[0].files[WORKFLOW_PATH]);
      expect(Object.keys(workflow.on)).toEqual(['pull_request', 'push', 'schedule', 'workflow_dispatch']);
      expect(workflow.on.push.branches).toEqual(['main']);
      // Repository 101 in Europe/Amsterdam: Monday 02:41 local standard time (UTC+1), written as UTC.
      expect(workflow.on.schedule[0].cron).toBe('41 1 * * 1');
      expect(gh.prs[0].files[WORKFLOW_PATH]).toContain('# weekly scan: Monday 02:41 Europe/Amsterdam standard time');
      expect(workflow.permissions).toEqual({ contents: 'read' });
      expect(workflow.jobs.spar.steps[1]).toEqual({
        uses: 'acme/spar/action@v1',
        with: { job: '${{ inputs.job }}' },
      });
    });

    it('does not open a second PR while the first is open', async () => {
      await syncNow();
      expect(gh.prs).toHaveLength(1);
    });

    it('keeps following the PR through a GitHub outage, and marks the repository installed once merged', async () => {
      gh.failures.push({ match: /^GET \/repos\/acme\/api\/pulls\/1$/, status: 502, message: 'Bad Gateway', times: 1 });
      await syncNow();
      expect(await repo('api')).toMatchObject({ setupStatus: 'pr_open', setupError: expect.stringContaining('502') });

      gh.merge(gh.prs[0]);
      await syncNow();
      expect(await repo('api')).toMatchObject({ setupStatus: 'installed', setupError: null });
    });

    it('explains an empty repository, and opens the PR after its first commit', async () => {
      const empty = gh.addRepo(109, 'empty', { branches: {} });
      await syncNow();
      expect(await repo('empty')).toMatchObject({ setupStatus: 'pending', setupError: expect.stringContaining('Push a first commit') });
      empty.branches.main = 'sha-first';
      await syncNow();
      expect(await repo('empty')).toMatchObject({ setupStatus: 'pr_open', setupError: null });
    });

    it('opens the PR once an archived repository is unarchived', async () => {
      gh.repos.find((r) => r.full_name === 'acme/legacy')!.archived = false;
      await syncNow();
      expect(await repo('legacy')).toMatchObject({ setupStatus: 'pr_open', setupError: null });
    });
  });

  describe('when the user declines a setup PR', () => {
    it('leaves the repository alone until asked, then opens the PR again', async () => {
      gh.addRepo(104, 'docs');
      await syncNow();
      prsFor('docs')[0].state = 'closed';
      await syncNow();
      expect(await repo('docs')).toMatchObject({ setupStatus: 'pr_closed' });
      await syncNow();
      expect(prsFor('docs')).toHaveLength(1);

      await json('post', '/api/github/repositories/104/setup').expect(202);
      await syncNow();
      expect(await repo('docs')).toMatchObject({ setupStatus: 'pr_open' });
      expect(prsFor('docs')).toHaveLength(2);
      // The spar/setup branch is left over from the first PR, so spar resets it instead of creating it.
      expect(gh.calls).toContain('PATCH /repos/acme/docs/git/refs/heads/spar/setup');
    });

    it('notices when the user reopens a declined PR on GitHub', async () => {
      gh.addRepo(105, 'cli');
      await syncNow();
      const pr = prsFor('cli')[0];
      pr.state = 'closed';
      await syncNow();
      expect(await repo('cli')).toMatchObject({ setupStatus: 'pr_closed' });
      pr.state = 'open';
      await syncNow();
      expect(await repo('cli')).toMatchObject({ setupStatus: 'pr_open' });
    });
  });

  describe('when GitHub pushes back', () => {
    it('stops for now on a rate limit and carries on with the next sync', async () => {
      gh.addRepo(106, 'svc-a');
      gh.addRepo(107, 'svc-b');
      gh.failures.push({ match: /^POST \/repos\/acme\/svc-a\/git\/refs$/, status: 403, message: 'You have exceeded a secondary rate limit', times: 1 });
      await syncNow();
      expect(await repo('svc-a')).toMatchObject({ setupStatus: 'pending', setupError: null });
      expect(await repo('svc-b')).toMatchObject({ setupStatus: 'pending' });
      expect(prsFor('svc-b')).toHaveLength(0);

      await syncNow();
      expect(await repo('svc-a')).toMatchObject({ setupStatus: 'pr_open' });
      expect(await repo('svc-b')).toMatchObject({ setupStatus: 'pr_open' });
    });

    it('keeps syncing other installations when one fails', async () => {
      gh.installations.unshift({ id: 2, account: { login: 'beta', type: 'Organization' }, repository_selection: 'all', suspended_at: null });
      gh.failures.push({ match: /^POST \/app\/installations\/2\/access_tokens$/, status: 403, message: 'Forbidden', times: 1 });
      gh.addRepo(108, 'after-failure');
      await syncNow();
      expect(await repo('after-failure')).toMatchObject({ setupStatus: 'pr_open' });
      gh.installations.shift();
      await syncNow();
    });
  });

  describe('webhooks', () => {
    const send = (event: string, payload: object, secret = gh.webhookSecret) => {
      const body = JSON.stringify(payload);
      return request(app.getHttpServer())
        .post('/api/github/webhook')
        .set('content-type', 'application/json')
        .set('x-github-event', event)
        .set('x-hub-signature-256', 'sha256=' + createHmac('sha256', secret).update(body).digest('hex'))
        .send(body);
    };

    it('rejects an unsigned or wrongly signed delivery', async () => {
      await send('installation', { action: 'created', installation: { id: 1 } }, 'wrong').expect(401);
      await request(app.getHttpServer()).post('/api/github/webhook').send({}).expect(401);
    });

    it('accepts a signed delivery whatever its content type', async () => {
      const body = JSON.stringify({ action: 'added', installation: { id: 1 } });
      await request(app.getHttpServer())
        .post('/API/github/webhook')
        .set('content-type', 'application/x-www-form-urlencoded')
        .set('x-github-event', 'installation_repositories')
        .set('x-hub-signature-256', 'sha256=' + createHmac('sha256', gh.webhookSecret).update(body).digest('hex'))
        .send(body)
        .expect(202);
    });

    it('drops a repository removed from the installation', async () => {
      gh.repos = gh.repos.filter((r) => r.full_name !== 'acme/docs');
      await send('installation_repositories', { action: 'removed', installation: { id: 1 } }).expect(202);
      await syncNow();
      expect(await repo('docs')).toBeUndefined();
    });

    it('forgets the installation when the App is uninstalled', async () => {
      gh.installations = [];
      await send('installation', { action: 'deleted', installation: { id: 1 } }).expect(202);
      await syncNow();
      expect((await status()).installations).toEqual([]);
    });
  });

  describe('recovery', () => {
    it('reports unreadable credentials after SPAR_SECRET_KEY changes, instead of failing', async () => {
      const other = await createApp({ ...config, secretKey: 'y'.repeat(64) }, false);
      await other.init();
      try {
        const otherAgent = request.agent(other.getHttpServer());
        await otherAgent.post('/api/login').send({ email: 'admin@acme.dev', password: PASSWORD }).expect(201);
        const res = await otherAgent.get('/api/github').expect(200);
        expect(res.body.app).toMatchObject({ name: 'spar-test', credentialsReadable: false });
      } finally {
        await other.close();
      }
    });

    it('disconnects GitHub, so it can be connected again', async () => {
      await json('delete', '/api/github/app').expect(204);
      expect(await status()).toMatchObject({ app: null, installations: [] });
    });
  });
});
