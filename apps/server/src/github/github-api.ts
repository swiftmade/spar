import { createHmac, createSign } from 'node:crypto';
import { safeEqual } from '../auth/password.js';

export class GitHubError extends Error {
  constructor(
    readonly status: number,
    message: string,
    /** GitHub signals rate limits with 429, or 403 plus rate-limit headers or message. */
    readonly rateLimited: boolean,
  ) {
    super(message);
  }
}

export const isStatus = (e: unknown, status: number): e is GitHubError => e instanceof GitHubError && e.status === status;

/** The request's result, or null when GitHub answers `status` (404 by default: "not there"). */
export async function orNull<T>(request: Promise<T>, status = 404): Promise<T | null> {
  try {
    return await request;
  } catch (e) {
    if (isStatus(e, status)) return null;
    throw e;
  }
}

interface RequestOptions {
  /** Full Authorization header value, e.g. `Bearer <jwt>` or `token <installation token>`. */
  auth?: string;
  body?: unknown;
}

const MAX_CACHED = 5000;

/** Open pull requests from `owner:branch` (the owner differs from the repository's for PRs from forks). */
export const openPullRequests = (api: GitHubApi, auth: string, fullName: string, owner: string, branch: string) =>
  api.request<Array<{ number: number; html_url: string; head: { sha: string } }>>(
    'GET',
    `/repos/${fullName}/pulls?state=open&head=${encodeURIComponent(`${owner}:${branch}`)}`,
    { auth },
  );

/**
 * Minimal GitHub REST client: enough for spar's handful of endpoints, no SDK needed.
 *
 * GETs are conditional: the client keeps each response's ETag and sends it back, and GitHub answers
 * 304 Not Modified when nothing changed. Those answers do not count against the rate limit (per GitHub's
 * REST docs), so spar's polling costs next to nothing while repositories are quiet.
 */
export class GitHubApi {
  private readonly cache = new Map<string, { etag: string; body: string; next: string | null }>();

  constructor(private readonly baseUrl: string) {}

  async request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
    if (method === 'GET') return JSON.parse((await this.get(this.baseUrl + path, opts.auth)).body) as T;
    const res = await this.fetch(method, this.baseUrl + path, opts);
    return (res.status === 204 ? undefined : await res.json()) as T;
  }

  /**
   * Downloads a binary (e.g. an artifact zip, which GitHub serves through a redirect), refusing anything over
   * `maxBytes`. Allows five minutes rather than the usual 30 seconds: tens of megabytes on a slow link take time.
   */
  async download(path: string, auth: string, maxBytes: number): Promise<Uint8Array> {
    const res = await this.fetch('GET', this.baseUrl + path, { auth }, {}, 5 * 60_000);
    if (Number(res.headers.get('content-length') ?? 0) > maxBytes) throw new Error(`Download of ${path} is too large.`);
    const body = new Uint8Array(await res.arrayBuffer());
    if (body.byteLength > maxBytes) throw new Error(`Download of ${path} is too large.`);
    return body;
  }

  /** Follows `Link: rel="next"` and concatenates the items `pick` extracts from each page. */
  async paginate<P, T>(path: string, auth: string, pick: (page: P) => T[]): Promise<T[]> {
    const items: T[] = [];
    let url: string | null = this.baseUrl + path + (path.includes('?') ? '&' : '?') + 'per_page=100';
    while (url) {
      const page = await this.get(url, auth);
      items.push(...pick(JSON.parse(page.body) as P));
      url = page.next;
    }
    return items;
  }

  /** A GET that reuses the cached body when GitHub answers 304 Not Modified. */
  private async get(url: string, auth: string | undefined): Promise<{ body: string; next: string | null }> {
    const cached = this.cache.get(url);
    const res = await this.fetch('GET', url, { auth }, cached ? { 'if-none-match': cached.etag } : {});
    if (res.status === 304 && cached) return cached;
    const page = { body: await res.text(), next: /<([^>]+)>;\s*rel="next"/.exec(res.headers.get('link') ?? '')?.[1] ?? null };
    const etag = res.headers.get('etag');
    this.cache.delete(url); // re-insert last, so the oldest entries are the ones dropped
    if (etag) {
      this.cache.set(url, { etag, ...page });
      if (this.cache.size > MAX_CACHED) this.cache.delete(this.cache.keys().next().value!);
    }
    return page;
  }

  private async fetch(
    method: string,
    url: string,
    { auth, body }: RequestOptions,
    extraHeaders: Record<string, string> = {},
    timeoutMs = 30_000,
  ): Promise<Response> {
    const res = await fetch(url, {
      method,
      headers: {
        accept: 'application/vnd.github+json',
        'x-github-api-version': '2022-11-28',
        'user-agent': 'spar',
        ...(auth ? { authorization: auth } : {}),
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...extraHeaders,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok && res.status !== 304) {
      const text = await res.text();
      let message = text;
      try {
        message = (JSON.parse(text) as { message?: string }).message ?? text;
      } catch {}
      const rateLimited =
        res.status === 429 ||
        (res.status === 403 &&
          (res.headers.get('x-ratelimit-remaining') === '0' || res.headers.has('retry-after') || /rate limit/i.test(message)));
      throw new GitHubError(res.status, `GitHub ${method} ${new URL(url).pathname} → ${res.status}: ${message}`, rateLimited);
    }
    return res;
  }
}

/**
 * A short-lived JWT that authenticates as the GitHub App itself (RS256; GitHub allows at most 10 minutes).
 * Issued 60 s in the past for clock drift, and expiring 8 minutes after it is made.
 */
export function appJwt(appId: number, privateKeyPem: string, now = Date.now()): string {
  const iat = Math.floor(now / 1000) - 60; // allow for clock drift, as GitHub recommends
  const encode = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const unsigned = `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode({ iat, exp: iat + 540, iss: String(appId) })}`;
  const signature = createSign('RSA-SHA256').update(unsigned).sign(privateKeyPem, 'base64url');
  return `${unsigned}.${signature}`;
}

/** Checks the `X-Hub-Signature-256` header GitHub sends with each webhook. */
export function verifyWebhookSignature(secret: string, rawBody: Buffer, header: string | undefined): boolean {
  if (!header) return false;
  return safeEqual(header, 'sha256=' + createHmac('sha256', secret).update(rawBody).digest('hex'));
}
