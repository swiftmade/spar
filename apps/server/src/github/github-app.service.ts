import { randomBytes } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { eq } from 'drizzle-orm';
import { CONFIG, type Config } from '../config.js';
import { SecretBox } from '../crypto/secret-box.js';
import { DB, type Db } from '../db/db.module.js';
import { githubApp, type Installation, installations } from '../db/schema.js';
import { GitHubApi, appJwt } from './github-api.js';

/** Response of POST /app-manifests/{code}/conversions (only the fields spar keeps). */
interface ManifestConversion {
  id: number;
  slug: string;
  name: string;
  html_url: string;
  owner: { login: string };
  client_id: string;
  client_secret: string;
  webhook_secret: string | null;
  pem: string;
}

/**
 * Repository permissions spar asks for once, at App creation, so later milestones do not
 * force every installation to re-approve: setup and fix PRs (contents, pull_requests, workflows),
 * PR comments (issues), status (checks), starting scans and fixes (actions).
 */
const PERMISSIONS = {
  metadata: 'read',
  contents: 'write',
  pull_requests: 'write',
  workflows: 'write',
  issues: 'write',
  checks: 'write',
  actions: 'write',
} as const;
// workflow_run tells spar a scan finished, so it can collect the results at once instead of on the next poll.
const EVENTS = ['pull_request', 'push', 'issue_comment', 'workflow_run'];

interface Credentials {
  appId: number;
  privateKey: string;
  webhookSecret: string | null;
}

@Injectable()
export class GitHubAppService {
  readonly api: GitHubApi;
  private readonly tokens = new Map<number, { token: string; expiresAt: number }>();
  /** Decrypted once and kept in memory; `undefined` means not loaded yet, `null` means no App. */
  private credentials?: Credentials | null;
  private jwt?: { value: string; expiresAt: number };

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly box: SecretBox,
  ) {
    this.api = new GitHubApi(config.githubApiUrl);
  }

  hasApp(): boolean {
    return this.loadCredentials() !== null;
  }

  /**
   * The App's public details for the dashboard. Works even when the stored secrets cannot be
   * decrypted (SPAR_SECRET_KEY changed): it then reports `credentialsReadable: false`.
   */
  appInfo() {
    const row = this.db
      .select({ slug: githubApp.slug, name: githubApp.name, htmlUrl: githubApp.htmlUrl })
      .from(githubApp)
      .get();
    if (!row) return null;
    let credentialsReadable = true;
    try {
      this.loadCredentials();
    } catch {
      credentialsReadable = false;
    }
    return { name: row.name, htmlUrl: row.htmlUrl, installUrl: this.installUrl(row.slug), credentialsReadable };
  }

  webhookSecret(): string | null {
    return this.loadCredentials()?.webhookSecret ?? null;
  }

  /**
   * Whether GitHub can tell spar about changes: the App was created with a webhook and spar is reachable.
   * Decided from the stored App, not only from SPAR_URL, because the App's webhook is fixed when it is created.
   */
  webhooksActive(): boolean {
    if (!this.config.publiclyReachable) return false;
    try {
      return this.webhookSecret() !== null;
    } catch {
      return false;
    }
  }

  /** Follows a rename on GitHub: it changes the App's address too, which spar links to. Call through SyncService. */
  async syncApp(): Promise<void> {
    const app = await this.api.request<{ id: number; slug: string; name: string; html_url: string }>('GET', '/app', { auth: this.appAuth() });
    this.db.update(githubApp).set({ slug: app.slug, name: app.name, htmlUrl: app.html_url }).where(eq(githubApp.id, app.id)).run();
  }

  /** Points the App's webhook at the current SPAR_URL, in case it changed since the App was created. */
  async syncWebhookUrl(): Promise<void> {
    if (!this.webhooksActive()) return;
    const url = `${this.config.url}/api/github/webhook`;
    const current = await this.api.request<{ url: string }>('GET', '/app/hook/config', { auth: this.appAuth() });
    if (current.url !== url) {
      await this.api.request('PATCH', '/app/hook/config', { auth: this.appAuth(), body: { url } });
    }
  }

  /** The form GitHub's manifest flow expects: POST `manifest` (JSON) to `action`. */
  manifestForm(org: string | undefined, state: string): { action: string; manifest: string } {
    const base = org
      ? `${this.config.githubUrl}/organizations/${encodeURIComponent(org)}/settings/apps/new`
      : `${this.config.githubUrl}/settings/apps/new`;
    const url = this.config.url;
    const manifest = {
      // App names are unique across GitHub; the suffix avoids collisions. It can be renamed on GitHub later.
      name: `spar-${randomBytes(3).toString('hex')}`,
      url,
      description: 'Security scanning and fixes, self-hosted.',
      // GitHub cannot reach a local address, so no webhook then: spar polls instead.
      ...(this.config.publiclyReachable ? { hook_attributes: { url: `${url}/api/github/webhook`, active: true } } : {}),
      redirect_url: `${url}/api/github/manifest/callback`,
      setup_url: `${url}/api/github/installed`,
      setup_on_update: true,
      public: false,
      default_permissions: PERMISSIONS,
      default_events: this.config.publiclyReachable ? EVENTS : [],
    };
    return { action: `${base}?state=${encodeURIComponent(state)}`, manifest: JSON.stringify(manifest) };
  }

  /** Exchanges the one-time code from the manifest redirect for the App's credentials. */
  convertManifest(code: string): Promise<ManifestConversion> {
    return this.api.request<ManifestConversion>('POST', `/app-manifests/${encodeURIComponent(code)}/conversions`);
  }

  /** Stores a newly created App, replacing any previous one. Call through SyncService, which owns these tables. */
  storeApp(c: ManifestConversion): void {
    this.reset(() =>
      this.db
        .insert(githubApp)
        .values({
          id: c.id,
          slug: c.slug,
          name: c.name,
          htmlUrl: c.html_url,
          ownerLogin: c.owner.login,
          clientId: c.client_id,
          clientSecret: this.box.encrypt(c.client_secret),
          webhookSecret: c.webhook_secret ? this.box.encrypt(c.webhook_secret) : null,
          privateKey: this.box.encrypt(c.pem),
        })
        .run(),
    );
  }

  /**
   * Forgets the App and everything synced through it. The App itself stays on GitHub (delete it there);
   * this is how to start over, e.g. after SPAR_SECRET_KEY was lost. Call through SyncService.
   */
  disconnect(): void {
    this.reset();
  }

  installUrl(slug: string): string {
    return `${this.config.githubUrl}/apps/${slug}/installations/new`;
  }

  /** Where the account owner changes which repositories the App can see. */
  settingsUrl(inst: Pick<Installation, 'id' | 'accountLogin' | 'accountType'>): string {
    return inst.accountType === 'Organization'
      ? `${this.config.githubUrl}/organizations/${encodeURIComponent(inst.accountLogin)}/settings/installations/${inst.id}`
      : `${this.config.githubUrl}/settings/installations/${inst.id}`;
  }

  /** Authenticates as the App itself. The JWT is valid for 8 minutes (see appJwt); spar reuses it for 5. */
  appAuth(): string {
    if (!this.jwt || this.jwt.expiresAt < Date.now()) {
      const creds = this.loadCredentials();
      if (!creds) throw new Error('No GitHub App is connected');
      this.jwt = { value: appJwt(creds.appId, creds.privateKey), expiresAt: Date.now() + 5 * 60_000 };
    }
    return `Bearer ${this.jwt.value}`;
  }

  /** An installation access token (valid one hour), cached until five minutes before expiry. */
  async installationAuth(installationId: number): Promise<string> {
    const cached = this.tokens.get(installationId);
    if (cached && cached.expiresAt - Date.now() > 5 * 60_000) return `token ${cached.token}`;
    const res = await this.api.request<{ token: string; expires_at: string }>(
      'POST',
      `/app/installations/${installationId}/access_tokens`,
      { auth: this.appAuth() },
    );
    this.tokens.set(installationId, { token: res.token, expiresAt: Date.parse(res.expires_at) });
    return `token ${res.token}`;
  }

  forgetToken(installationId: number): void {
    this.tokens.delete(installationId);
  }

  /** Throws if the stored secrets cannot be decrypted, and then tries again on the next call. */
  private loadCredentials(): Credentials | null {
    if (this.credentials === undefined) {
      const row = this.db
        .select({ id: githubApp.id, privateKey: githubApp.privateKey, webhookSecret: githubApp.webhookSecret })
        .from(githubApp)
        .get();
      this.credentials = row
        ? {
            appId: row.id,
            privateKey: this.box.decrypt(row.privateKey),
            webhookSecret: row.webhookSecret && this.box.decrypt(row.webhookSecret),
          }
        : null;
    }
    return this.credentials;
  }

  /** Clears the App, its installations (a new App cannot see the old one's) and every cached credential. */
  private reset(then?: () => void): void {
    this.db.transaction(() => {
      this.db.delete(installations).run();
      this.db.delete(githubApp).run();
      then?.();
    });
    this.tokens.clear();
    this.credentials = undefined;
    this.jwt = undefined;
  }
}
