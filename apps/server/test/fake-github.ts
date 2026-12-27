import { createHash, createVerify, generateKeyPairSync } from 'node:crypto';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

interface FakeRepo {
  id: number;
  full_name: string;
  default_branch: string;
  private: boolean;
  archived: boolean;
  /** Files on the default branch, by path. */
  files: Record<string, string>;
  branches: Record<string, string>;
}

export interface FakeRun {
  id: number;
  repo: string;
  event: string;
  head_branch: string;
  head_sha: string;
  conclusion: string;
  updated_at: string;
  /** The zip spar downloads as the run's `spar-results` artifact, if the run left one. */
  artifact?: Uint8Array;
  expired?: boolean;
  pull_requests?: Array<{ number: number }>;
  head_repository?: { owner: { login: string } };
  run_attempt?: number;
}

type OsvQuery = { package: { ecosystem: string; name: string }; version: string; page_token?: string };
type OsvResult = { vulns?: Array<{ id: string; modified: string }>; next_page_token?: string | null };

interface FakePr {
  number: number;
  repo: string;
  head: string;
  /** For PRs from forks: the fork's owner. */
  headOwner?: string;
  headSha?: string;
  state: 'open' | 'closed';
  merged: boolean;
  files: Record<string, string>;
}

/**
 * An in-memory stand-in for the parts of GitHub's REST API spar uses. It checks the App JWT's
 * signature with the App's public key and only accepts installation tokens it issued.
 */
export class FakeGitHub {
  readonly keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  readonly appId = 4242;
  /** What the App is called now; renaming it on GitHub changes its address too. */
  appSlug = 'spar-test';
  readonly webhookSecret = 'fake-webhook-secret';
  installations = [{ id: 1, account: { login: 'acme', type: 'Organization' }, repository_selection: 'selected', suspended_at: null as string | null }];
  repos: FakeRepo[] = [];
  prs: FakePr[] = [];
  /** Files written per `repo@branch`. */
  branchFiles: Record<string, Record<string, string>> = {};
  calls: string[] = [];
  /** GETs answered 304 Not Modified because the client sent a matching ETag. */
  notModified = 0;
  runs: FakeRun[] = [];
  comments: Array<{ id: number; repo: string; issue: number; body: string }> = [];
  /** Releases and the commits of tags; `workflow: false` marks a tag from before spar's workflow. */
  releases: Array<{ id: number; repo: string; tag_name: string; published_at: string; draft?: boolean; prerelease?: boolean; sha: string; workflow?: boolean }> = [];
  dispatches: Array<{ repo: string; ref: string }> = [];
  /** Stand-ins for CISA's KEV feed and FIRST's EPSS API, served from this server too. */
  kev = ['CVE-2021-23337'];
  epss: Record<string, number> = { 'CVE-2021-23337': 0.2, 'CVE-2020-8203': 0.05 };
  /** OSV: advisories by id, and which ids affect `ecosystem|name|version`. */
  osvVulns: Record<string, { id: string; modified: string; [k: string]: unknown }> = {};
  osvAffects: Record<string, string[]> = {};
  /** Advisories per querybatch response, over all its queries. Like OSV, a query it did not get to has a token and no `vulns`. */
  osvPageSize = Infinity;
  /** The queries of each querybatch request, and a way to break its answer. */
  osvBatches: OsvQuery[][] = [];
  osvTamper: (results: OsvResult[]) => OsvResult[] = (results) => results;
  /** Anthropic's Messages API: what it was asked, with which key, and how it answers. */
  claudeCalls: Array<{ key: string; body: any }> = [];
  claude: (body: any) => [number, unknown] = () => [500, {}];
  /** deps.dev: licenses by `SYSTEM|name|version`, and every package it was asked about. */
  licenses: Record<string, Array<{ license: string; spdx: string }>> = {};
  licenseLookups: string[] = [];
  /** Messages posted to /hooks/alerts (a Slack-style incoming webhook). */
  alerts: string[] = [];
  /** Injected failures: the next `times` requests matching `match` (against "METHOD /path") get this response, once `after` of them went through. */
  failures: Array<{ match: RegExp; status: number; message: string; times: number; after?: number }> = [];
  private tokens = new Map<string, number>();
  private server?: Server;
  url = '';

  addRepo(id: number, name: string, extra: Partial<FakeRepo> = {}): FakeRepo {
    const repo: FakeRepo = {
      id,
      full_name: `acme/${name}`,
      default_branch: 'main',
      private: true,
      archived: false,
      files: {},
      branches: { main: `sha-${id}` },
      ...extra,
    };
    this.repos.push(repo);
    return repo;
  }

  async start(): Promise<void> {
    this.server = createServer((req, res) => {
      this.handle(req)
        .then(([status, body, headers]) => {
          const binary = body instanceof Uint8Array;
          // Like GitHub: JSON GETs carry an ETag, and a matching If-None-Match gets 304 with no body.
          if (req.method === 'GET' && status === 200 && !binary) {
            const etag = `"${createHash('sha1').update(JSON.stringify(body)).digest('hex')}"`;
            if (req.headers['if-none-match'] === etag) {
              this.notModified++;
              res.writeHead(304, { etag });
              return res.end();
            }
            headers = { ...headers, etag };
          }
          res.writeHead(status, { 'content-type': binary ? 'application/zip' : 'application/json', ...headers });
          res.end(body === undefined ? undefined : binary ? body : JSON.stringify(body));
        })
        .catch((e) => {
          res.writeHead(500);
          res.end(String(e));
        });
    });
    await new Promise<void>((r) => this.server!.listen(0, '127.0.0.1', r));
    this.url = `http://127.0.0.1:${(this.server!.address() as AddressInfo).port}`;
  }

  stop(): Promise<void> {
    return new Promise((r) => this.server?.close(() => r()));
  }

  private app() {
    return { id: this.appId, slug: this.appSlug, name: this.appSlug, html_url: `https://github.com/apps/${this.appSlug}` };
  }

  private verifyAppJwt(auth: string | undefined): boolean {
    const jwt = auth?.replace(/^Bearer /, '') ?? '';
    const [h, p, s] = jwt.split('.');
    if (!h || !p || !s) return false;
    const ok = createVerify('RSA-SHA256').update(`${h}.${p}`).verify(this.keys.publicKey, s, 'base64url');
    const payload = JSON.parse(Buffer.from(p, 'base64url').toString()) as { iss: string; exp: number };
    return ok && payload.iss === String(this.appId) && payload.exp > Date.now() / 1000;
  }

  private async handle(req: IncomingMessage): Promise<[number, unknown?, Record<string, string>?]> {
    const url = new URL(req.url!, 'http://x');
    const path = url.pathname;
    const method = req.method!;
    this.calls.push(`${method} ${path}`);
    const failure = this.failures.find((f) => f.times > 0 && f.match.test(`${method} ${path}`));
    if (failure?.after) failure.after--;
    else if (failure) {
      failure.times--;
      return [failure.status, { message: failure.message }];
    }
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : undefined;
    const auth = req.headers.authorization;
    const notFound: [number, unknown] = [404, { message: 'Not Found' }];

    let m: RegExpMatchArray | null;
    // Public endpoints, no GitHub auth: exploitability feeds, and the blob storage artifact downloads redirect to.
    if (path === '/intel/kev.json') return [200, { vulnerabilities: this.kev.map((cveID) => ({ cveID })) }];
    if (path === '/intel/epss') {
      const ids = (url.searchParams.get('cve') ?? '').split(',');
      return [200, { data: ids.filter((id) => id in this.epss).map((cve) => ({ cve, epss: String(this.epss[cve]), percentile: '0.9' })) }];
    }
    if (method === 'POST' && path === '/deps/v3alpha/versionbatch') {
      const { requests } = body as { requests: Array<{ versionKey: { system: string; name: string; version: string } }> };
      return [200, { responses: requests.map((request) => {
        const k = `${request.versionKey.system}|${request.versionKey.name}|${request.versionKey.version}`;
        this.licenseLookups.push(k);
        return { request, ...(this.licenses[k] ? { version: { versionKey: request.versionKey, licenseDetails: this.licenses[k] } } : {}) };
      }), nextPageToken: '' }];
    }
    if (method === 'POST' && path === '/anthropic/v1/messages') {
      this.claudeCalls.push({ key: String(req.headers['x-api-key']), body });
      const [status, answer] = this.claude(body);
      return [status, answer];
    }
    if (method === 'POST' && path === '/osv/querybatch') {
      const queries = (body as { queries: OsvQuery[] }).queries;
      this.osvBatches.push(queries);
      let room = this.osvPageSize;
      const results = queries.map((q): OsvResult => {
        const ids = this.osvAffects[`${q.package.ecosystem}|${q.package.name}|${q.version}`] ?? [];
        const from = Number(q.page_token ?? 0);
        const page = ids.slice(from, from + room);
        room -= page.length;
        const next = from + page.length;
        return {
          ...(page.length ? { vulns: page.map((id) => ({ id, modified: this.osvVulns[id].modified })) } : {}),
          ...(next < ids.length ? { next_page_token: String(next) } : {}),
        };
      });
      return [200, { results: this.osvTamper(results) }];
    }
    if ((m = path.match(/^\/osv\/vulns\/(.+)$/))) return this.osvVulns[decodeURIComponent(m[1])] ? [200, this.osvVulns[decodeURIComponent(m[1])]] : notFound;
    if (method === 'POST' && path === '/hooks/alerts') {
      this.alerts.push((body as { text: string }).text);
      return [200, 'ok'];
    }
    if ((m = path.match(/^\/blob\/(\d+)$/))) {
      const run = this.runs.find((r) => r.id === Number(m![1]));
      return run?.artifact ? [200, run.artifact] : notFound;
    }

    if (method === 'POST' && (m = path.match(/^\/app-manifests\/([^/]+)\/conversions$/))) {
      if (m[1] !== 'good-code') return notFound;
      return [201, {
        ...this.app(),
        owner: { login: 'acme' }, client_id: 'Iv1.client', client_secret: 'client-secret',
        webhook_secret: this.webhookSecret,
        pem: this.keys.privateKey.export({ type: 'pkcs1', format: 'pem' }).toString(),
      }];
    }

    if (path === '/app' || path.startsWith('/app/')) {
      if (!this.verifyAppJwt(auth)) return [401, { message: 'Bad JWT' }];
      if (method === 'GET' && path === '/app') return [200, this.app()];
      if (method === 'GET' && path === '/app/installations') return [200, this.installations];
      if ((m = path.match(/^\/app\/installations\/(\d+)$/))) {
        const inst = this.installations.find((i) => i.id === Number(m![1]));
        return inst ? [200, inst] : notFound;
      }
      if (method === 'POST' && (m = path.match(/^\/app\/installations\/(\d+)\/access_tokens$/))) {
        const token = `ghs_${Math.random().toString(36).slice(2)}`;
        this.tokens.set(token, Number(m[1]));
        return [201, { token, expires_at: new Date(Date.now() + 3600_000).toISOString() }];
      }
      return notFound;
    }

    if (!this.tokens.has(auth?.replace(/^token /, '') ?? '')) return [401, { message: 'Bad credentials' }];

    if (method === 'GET' && path === '/installation/repositories') {
      // Two pages, so pagination is exercised.
      const page = Number(url.searchParams.get('page') ?? 1);
      const items = this.repos.slice((page - 1) * 2, page * 2);
      const headers: Record<string, string> =
        page * 2 < this.repos.length ? { link: `<${this.url}/installation/repositories?per_page=100&page=${page + 1}>; rel="next"` } : {};
      return [200, { total_count: this.repos.length, repositories: items }, headers];
    }

    m = path.match(/^\/repos\/([^/]+\/[^/]+)\/(.*)$/);
    const repo = m && this.repos.find((r) => r.full_name === m![1]);
    if (!repo) return notFound;
    const rest = m![2];

    if (method === 'GET' && rest.startsWith('contents/')) {
      const file = repo.files[decodeURIComponent(rest.slice('contents/'.length))];
      return file === undefined ? notFound : [200, { content: Buffer.from(file).toString('base64'), sha: `blob-${file.length}` }];
    }
    if (method === 'GET' && rest === 'actions/workflows/spar.yml/runs') {
      if (!repo.files['.github/workflows/spar.yml']) return notFound;
      const perPage = Number(url.searchParams.get('per_page') ?? 30);
      const page = Number(url.searchParams.get('page') ?? 1);
      const runs = this.runs
        .filter((r) => r.repo === repo.full_name)
        .sort((a, b) => b.id - a.id)
        .slice((page - 1) * perPage, page * perPage);
      return [200, { workflow_runs: runs.map(({ artifact: _, expired: __, ...r }) => ({ ...r, html_url: `https://github.com/${r.repo}/actions/runs/${r.id}` })) }];
    }
    if (method === 'POST' && rest === 'actions/workflows/spar.yml/dispatches') {
      if (!repo.files['.github/workflows/spar.yml']) return notFound;
      if (this.releases.some((r) => r.repo === repo.full_name && r.tag_name === body.ref && r.workflow === false)) return [422, { message: "Workflow does not have 'workflow_dispatch' trigger" }];
      this.dispatches.push({ repo: repo.full_name, ref: body.ref });
      return [204];
    }
    if (method === 'GET' && (m = rest.match(/^actions\/runs\/(\d+)\/artifacts$/))) {
      const run = this.runs.find((r) => r.repo === repo.full_name && r.id === Number(m![1]));
      const artifacts = run?.artifact ? [{ id: run.id, name: 'spar-results', size_in_bytes: run.artifact.byteLength, expired: !!run.expired }] : [];
      return [200, { total_count: artifacts.length, artifacts }];
    }
    if (method === 'GET' && (m = rest.match(/^actions\/artifacts\/(\d+)\/zip$/))) {
      // Like GitHub: a redirect to short-lived blob storage.
      return [302, undefined, { location: `${this.url}/blob/${m[1]}` }];
    }
    if (method === 'GET' && rest === 'releases') return [200, this.releases.filter((r) => r.repo === repo.full_name).map(({ sha: _, workflow: __, ...r }) => ({ draft: false, prerelease: false, ...r }))];
    if (method === 'GET' && (m = rest.match(/^commits\/refs\/tags\/(.+)$/))) {
      const release = this.releases.find((r) => r.repo === repo.full_name && r.tag_name === decodeURIComponent(m![1]));
      return release ? [200, { sha: release.sha }] : [422, { message: 'No commit found for SHA' }];
    }
    if (method === 'GET' && rest === 'pulls') {
      const [owner, head] = url.searchParams.get('head')!.split(':');
      const repoOwner = repo.full_name.split('/')[0];
      return [
        200,
        this.prs
          .filter((p) => p.repo === repo.full_name && p.head === head && (p.headOwner ?? repoOwner) === owner && p.state === 'open')
          .map(this.prJson),
      ];
    }
    if (method === 'POST' && (m = rest.match(/^issues\/(\d+)\/comments$/))) {
      const comment = { id: 9000 + this.comments.length, repo: repo.full_name, issue: Number(m[1]), body: body.body };
      this.comments.push(comment);
      return [201, { id: comment.id }];
    }
    if (method === 'PATCH' && (m = rest.match(/^issues\/comments\/(\d+)$/))) {
      const comment = this.comments.find((c) => c.repo === repo.full_name && c.id === Number(m![1]));
      if (!comment) return notFound;
      comment.body = body.body;
      return [200, { id: comment.id }];
    }
    if (method === 'GET' && (m = rest.match(/^git\/ref\/heads\/(.+)$/))) {
      if (Object.keys(repo.branches).length === 0) return [409, { message: 'Git Repository is empty.' }];
      const sha = repo.branches[decodeURIComponent(m[1])];
      return sha ? [200, { object: { sha } }] : notFound;
    }
    if (method === 'POST' && rest === 'git/refs') {
      const name = body.ref.replace('refs/heads/', '');
      if (repo.branches[name]) return [422, { message: 'Reference already exists' }];
      repo.branches[name] = body.sha;
      this.branchFiles[`${repo.full_name}@${name}`] = {};
      return [201, {}];
    }
    if (method === 'PATCH' && (m = rest.match(/^git\/refs\/heads\/(.+)$/))) {
      repo.branches[m[1]] = body.sha;
      this.branchFiles[`${repo.full_name}@${m[1]}`] = {};
      return [200, {}];
    }
    if (method === 'PUT' && rest.startsWith('contents/')) {
      const key = `${repo.full_name}@${body.branch}`;
      if (!this.branchFiles[key]) return notFound;
      this.branchFiles[key][rest.slice('contents/'.length)] = Buffer.from(body.content, 'base64').toString();
      return [201, {}];
    }
    if (method === 'POST' && rest === 'pulls') {
      const pr: FakePr = {
        number: this.prs.length + 1, repo: repo.full_name, head: body.head, state: 'open', merged: false,
        files: { ...this.branchFiles[`${repo.full_name}@${body.head}`] },
      };
      this.prs.push(pr);
      return [201, this.prJson(pr)];
    }
    if (method === 'GET' && (m = rest.match(/^pulls\/(\d+)$/))) {
      const pr = this.prs.find((p) => p.repo === repo.full_name && p.number === Number(m![1]));
      return pr ? [200, this.prJson(pr)] : notFound;
    }
    return notFound;
  }

  private prJson = (pr: FakePr) => ({
    number: pr.number,
    state: pr.state,
    merged: pr.merged,
    html_url: `https://github.com/${pr.repo}/pull/${pr.number}`,
    head: { sha: pr.headSha ?? 'unknown' },
  });

  merge(pr: FakePr) {
    pr.state = 'closed';
    pr.merged = true;
    Object.assign(this.repos.find((r) => r.full_name === pr.repo)!.files, pr.files);
  }
}
