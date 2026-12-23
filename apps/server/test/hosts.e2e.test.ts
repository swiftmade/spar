import 'reflect-metadata';
import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/bootstrap.js';
import { loadConfig } from '../src/config.js';

// A real report from spar-agent on an Ubuntu 20.04 test server: nginx, PHP 7.4, Node.js as root on :3000,
// Redis on all interfaces, sshd allowing root password logins, a pending reboot, glibc needing an update.
const fixture = JSON.parse(readFileSync(join(import.meta.dirname, 'fixtures/agent-report.json'), 'utf8'));
const release = (name: string, isEol: boolean, latest?: string) => ({ name, isEol, eolFrom: isEol ? '2024-01-01' : null, latest: latest ? { name: latest } : null });
const EOL: Record<string, object[]> = {
  ubuntu: [release('20.04', true), release('24.04', false)],
  php: [release('7.4', true, '7.4.33'), release('8.4', false, '8.4.10')],
  nodejs: [release('10', true, '10.24.1'), release('18', false, '18.20.4')],
  nginx: [release('1.18', true, '1.18.0')],
  mysql: [release('8.0', false, '8.0.40')],
};

describe('hosts', () => {
  let app: INestApplication;
  let agent: ReturnType<typeof request.agent>;
  let eolServer: Server;
  let eolDown = false;
  const notices: string[] = [];
  let id: number;
  let key: string;

  const report = (key: string, body: object) =>
    request(app.getHttpServer()).post('/api/agent/report').set('authorization', `Bearer ${key}`).send(body);
  const issues = async (status = 'open') =>
    ((await agent.get(`/api/assets/${id}?status=${status}`).expect(200)).body.issues as Array<{ key: string; severity: string; title: string; kind: string; findings: unknown[] }>).map(
      (i) => `${i.severity} ${i.title}`,
    );

  const first = {
    ...fixture,
    runtimes: [...fixture.runtimes, { name: 'nodejs', version: '18.1.0', path: '/usr/local/bin/node', users: ['app'], processes: 2 }],
    listeners: [...fixture.listeners, { proto: 'tcp', address: '0.0.0.0', port: 3306, process: 'docker-proxy', pid: 99, user: 'root' }],
    docker: {
      version: '27.0.1',
      containers: [
        { id: 'aaaaaaaaaaaa', name: 'legacy', image: 'php:7.4-fpm', privileged: true, networkMode: 'bridge', user: '', dockerSocket: false, ports: [] },
        { id: 'bbbbbbbbbbbb', name: 'db', image: 'mysql:8.0', privileged: false, networkMode: 'bridge', user: '', dockerSocket: false, ports: [{ hostIp: '0.0.0.0', hostPort: 3306, containerPort: 3306, proto: 'tcp' }] },
      ],
    },
  };

  beforeAll(async () => {
    eolServer = createServer(async (req, res) => {
      if (req.url === '/hook') {
        let raw = '';
        for await (const c of req) raw += c;
        notices.push(JSON.parse(raw).text);
        return void res.writeHead(200).end('ok');
      }
      const product = /\/products\/([^/]+)$/.exec(req.url ?? '')?.[1] ?? '';
      if (eolDown || !EOL[product]) return void res.writeHead(eolDown ? 500 : 404).end();
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ result: { releases: EOL[product] } }));
    });
    await new Promise<void>((r) => eolServer.listen(0, '127.0.0.1', r));
    const port = (eolServer.address() as { port: number }).port;
    app = await createApp(
      {
        ...loadConfig({
          SPAR_URL: 'https://spar.example.com',
          SPAR_SECRET_KEY: 'x'.repeat(64),
          SPAR_SETUP_TOKEN: 'setup-token-for-tests',
          DATABASE_PATH: join(mkdtempSync(join(tmpdir(), 'spar-hosts-')), 'spar.db'),
          SPAR_WEB_DIST: '/nonexistent',
          SPAR_EOL_URL: `http://127.0.0.1:${port}`,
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
  });

  afterAll(async () => {
    await app?.close();
    eolServer?.close();
  });

  it('adds a host into a project, with a key shown once', async () => {
    const project = (await agent.post('/api/projects').send({ name: 'Shop' }).expect(201)).body;
    const added = (await agent.post('/api/hosts').send({ name: 'web-1', projectId: project.id }).expect(201)).body;
    ({ id, key } = added);
    expect(added.key).toMatch(/^spar_agent_[A-Za-z0-9_-]{43}$/);
    expect(added.server).toBe('https://spar.example.com');
    const page = (await agent.get(`/api/assets/${id}`).expect(200)).body;
    expect(page.asset).toMatchObject({ type: 'host', name: 'web-1', projects: [{ name: 'Shop' }] });
    expect(page.host).toEqual({ lastReportAt: null, agentVersion: null, facts: null, maintenance: null, timeZone: 'UTC' });
    expect(JSON.stringify(page)).not.toContain(key);

    // A server can be shared, so another project does not take it away from the first.
    const other = (await agent.post('/api/projects').send({ name: 'Blog', assetIds: [id] }).expect(201)).body;
    expect((await agent.get(`/api/assets/${id}`)).body.asset.projects.map((p: { name: string }) => p.name).sort()).toEqual(['Blog', 'Shop']);
    await agent.delete(`/api/projects/${other.id}`).send({}).expect(204);
  });

  it('refuses reports without the right key, or that do not fit the schema', async () => {
    await request(app.getHttpServer()).post('/api/agent/report').send(fixture).expect(401);
    await report('spar_agent_' + 'x'.repeat(43), fixture).expect(401);
    await report(key, { ...fixture, schema: 2 }).expect(400);
  });

  it('turns a report into findings, with severities that follow what is reachable', async () => {
    await report(key, first).expect(202);
    expect(await issues()).toEqual([
      'high Container legacy runs PHP 7.4, past its end of life',
      'high Container legacy runs privileged',
      'high MySQL accepts connections from the network on port 3306',
      'high Redis accepts connections from the network on port 6379',
      'high Root can log in over SSH with a password',
      'high Ubuntu 20.04.6 LTS no longer gets security updates',
      'medium glibc 2.31-0ubuntu9.17: static setuid binary dlopen may incorrectly search LD_LIBRARY_PATH',
      'medium node on port 3000 can be reached without going through the web server',
      'medium node serving port 3000 runs as root',
      'medium Node.js 18.1.0 is behind on fixes: 18.20.4 is out',
      'low Installed updates wait for a reboot',
    ]);
    const page = (await agent.get(`/api/assets/${id}`)).body;
    expect(page.host.agentVersion).toBe(fixture.agentVersion);
    expect(page.host.facts.host.os.prettyName).toBe('Ubuntu 20.04.6 LTS');
    expect(page.host.facts.packages).toEqual({ scanner: 'trivy', version: fixture.packages.version, vulnerable: 2 });
    expect(page.host.facts.sites[0].names).toContain('shop.example.com');
    const glibc = page.issues.find((i: { title: string }) => i.title.startsWith('glibc'));
    expect(glibc.findings).toHaveLength(1); // libc6 and libc-bin: one fix
    expect(glibc.upgradeTo).toBe('2.31-0ubuntu9.18');
    const mysql = page.issues.find((i: { title: string }) => i.title.startsWith('MySQL'));
    expect(mysql.findings[0].details.message).toContain('Docker publishes ports ahead of the host firewall');

    const shop = (await agent.get('/api/projects')).body.projects[0];
    expect(shop.openIssues).toEqual({ high: 6, medium: 4, low: 1 });
    expect(shop.assets[0]).toMatchObject({ type: 'host', host: { reporting: true } });
  });

  it('follows changes: a firewall lowers what it blocks, fixed settings close their issues', async () => {
    await report(key, {
      ...first,
      firewall: { tool: 'ufw', active: true, defaultDeny: true, allowed: ['22/tcp', '80,443/tcp', '6000:6100/tcp'], rulesKnown: true },
      ssh: { settings: { ...fixture.ssh.settings, permitrootlogin: 'without-password', passwordauthentication: 'no' } },
      docker: { ...first.docker, containers: first.docker.containers.filter((c: { name: string }) => c.name !== 'legacy') },
    }).expect(202);
    const open = await issues();
    expect(open).toContain('low Redis accepts connections from the network on port 6379');
    expect(open).toContain('high MySQL accepts connections from the network on port 3306'); // Docker bypasses ufw
    expect(open).not.toContain('medium node on port 3000 can be reached without going through the web server');
    expect(await issues('fixed')).toEqual(
      expect.arrayContaining(['high Root can log in over SSH with a password', 'high Container legacy runs privileged', 'medium node on port 3000 can be reached without going through the web server']),
    );
  });

  it('does not call a port blocked when the firewall’s rules are unknown, and finds datastores Docker publishes anywhere', async () => {
    await report(key, {
      ...first,
      firewall: { tool: 'iptables', active: true, defaultDeny: true, rulesKnown: false },
      docker: {
        ...first.docker,
        containers: [
          ...first.docker.containers,
          { id: 'cccccccccccc', name: 'pg', image: 'postgres:16', privileged: false, networkMode: 'bridge', user: '', dockerSocket: false, ports: [{ hostIp: '0.0.0.0', hostPort: 15432, containerPort: 5432, proto: 'tcp' }, { hostIp: '127.0.0.1', hostPort: 15433, containerPort: 5432, proto: 'tcp' }] },
        ],
      },
    }).expect(202);
    const page = (await agent.get(`/api/assets/${id}`)).body;
    const redis = page.issues.find((i: { title: string }) => i.title.startsWith('Redis'));
    expect(redis.severity).toBe('high');
    expect(redis.findings[0].details.message).toContain('could not read which ports it allows');
    expect(await issues()).toContain('high PostgreSQL accepts connections from the network on port 15432');
    expect((await issues()).filter((i) => i.includes('15433'))).toEqual([]);
  });

  it('keeps issues open when the facts behind them could not be collected', async () => {
    eolDown = true;
    await report(key, {
      ...first,
      host: { ...fixture.host, os: { ...fixture.host.os, id: 'debian', versionId: '10' } }, // a product not cached yet
      ssh: null,
      errors: { ...fixture.errors, ssh: 'sshd -T: permission denied' },
      packages: null,
      listeners: [],
      runtimes: [],
      docker: null,
    }).expect(202);
    const open = await issues();
    expect(open).toContain('high Ubuntu 20.04.6 LTS no longer gets security updates'); // EOL data missing: unchanged
    expect(open).toContain('medium glibc 2.31-0ubuntu9.17: static setuid binary dlopen may incorrectly search LD_LIBRARY_PATH'); // trivy missing
  });

  it('sends the maintenance window back with each report, once one is set', async () => {
    expect((await report(key, first).expect(202)).body).toEqual({ maintenance: null });
    await agent.put(`/api/hosts/${id}/maintenance`).send({ days: [2], start: '3:00', durationMinutes: 120 }).expect(400);
    await agent.put(`/api/hosts/${id}/maintenance`).send({ days: [4, 2, 2], start: '03:00', durationMinutes: 10 }).expect(400);
    await agent.put(`/api/hosts/${id}/maintenance`).send({ days: [4, 2, 2], start: '03:00', durationMinutes: 120 }).expect(200);
    const reply = (await report(key, first).expect(202)).body;
    expect(reply).toEqual({ maintenance: { days: [2, 4], start: '03:00', durationMinutes: 120, timeZone: 'UTC' } });
    expect((await agent.get(`/api/assets/${id}`)).body.host.maintenance).toEqual({ days: [2, 4], start: '03:00', durationMinutes: 120 });
    // What the agent asks right before rebooting: turning the window off shows at once.
    const ask = (k: string) => request(app.getHttpServer()).get('/api/agent/maintenance').set('authorization', `Bearer ${k}`);
    expect((await ask(key).expect(200)).body.maintenance).toMatchObject({ days: [2, 4] });
    await ask('spar_agent_' + 'x'.repeat(43)).expect(401);
    await agent.delete(`/api/hosts/${id}/maintenance`).send({}).expect(200);
    expect((await ask(key).expect(200)).body).toEqual({ maintenance: null });
    await agent.put(`/api/hosts/${id}/maintenance`).send({ days: [2, 4], start: '03:00', durationMinutes: 120 }).expect(200);
  });

  it('posts once when a maintenance reboot worked, and makes an issue when it did not', async () => {
    await agent.put('/api/settings/alert-webhook').send({ url: `http://127.0.0.1:${(eolServer.address() as { port: number }).port}/hook` }).expect(200);
    notices.length = 0;
    const rebooted = (ok: boolean) => ({
      ...first,
      maintenance: {
        allowed: true,
        windowInstalled: true,
        held: false,
        lastReboot: {
          at: '2026-12-22T03:41:00Z',
          kernelBefore: '5.15.0-91-generic',
          expectedKernel: '5.15.0-101-generic',
          kernelAfter: ok ? '5.15.0-101-generic' : '5.15.0-91-generic',
          rebooted: true,
          ok,
          ...(ok ? {} : { problem: 'rebooted, but the kernel is 5.15.0-91-generic, not the installed 5.15.0-101-generic: check the boot loader’s default' }),
        },
      },
    });
    await report(key, rebooted(true)).expect(202);
    await report(key, rebooted(true)).expect(202); // the same reboot, reported again
    await new Promise((r) => setTimeout(r, 50));
    expect(notices).toEqual(['web-1 rebooted in its maintenance window to apply updates (kernel 5.15.0-91-generic → 5.15.0-101-generic).']);
    await report(key, rebooted(false)).expect(202);
    expect(await issues()).toContain('medium The maintenance reboot did not do its job');
    expect(notices).toHaveLength(1);
  });

  it('stops accepting the old key once it is replaced, and forgets a removed host', async () => {
    const fresh = (await agent.post(`/api/hosts/${id}/key`).send({}).expect(201)).body.key;
    await report(key, fixture).expect(401);
    await report(fresh, fixture).expect(202);
    await agent.delete(`/api/hosts/${id}`).send({}).expect(200);
    await report(fresh, fixture).expect(401);
    await agent.get(`/api/assets/${id}`).expect(404);
  });
});
