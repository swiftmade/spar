import { setTimeout as sleep } from 'node:timers/promises';
import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnApplicationShutdown } from '@nestjs/common';
import { and, eq, inArray, notInArray } from 'drizzle-orm';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { assets, installations, repositories, type Repository } from '../db/schema.js';
import { GitHubError, orNull } from './github-api.js';
import { GitHubAppService } from './github-app.service.js';
import { SerialQueue } from '../serial-queue.js';
import { PollSchedule } from './poll-schedule.js';
import { checkSetupPr, expectedWorkflow, openSetupPr, type SetupOptions, type SetupState } from './setup-pr.js';

interface GhInstallation {
  id: number;
  account: { login: string; type: string } | null;
  repository_selection: string;
  suspended_at: string | null;
}

interface GhRepository {
  id: number;
  full_name: string;
  default_branch: string;
  private: boolean;
  archived: boolean;
}

/**
 * Keeps spar's copy of installations and repositories in step with GitHub, and drives each repository's
 * setup PR. Everything is a reconcile from GitHub's current state, so a webhook, the poll timer and the
 * "Sync now" button all do the same thing, and a missed webhook or a failed call is retried on the next poll.
 *
 * This service is the only writer of the App, installation and repository tables, and it makes every
 * write through one queue, so syncs, connects and disconnects never interleave.
 */
@Injectable()
export class SyncService implements OnApplicationBootstrap, OnApplicationShutdown {
  private readonly log = new Logger(SyncService.name);
  /** All writes to these tables go through here, one job at a time (see the class comment). */
  private readonly queue = new SerialQueue();
  private timer?: NodeJS.Timeout;
  /** Throttled syncs (see requestSync): when each key last ran, and a deferred run if one is scheduled. */
  private readonly throttle = new Map<string, { lastRun: number; timer?: NodeJS.Timeout }>();
  /** Pause after each repository that needed GitHub writes: GitHub asks for about a second between mutating requests. */
  writePauseMs = 1000;

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly github: GitHubAppService,
  ) {}

  onApplicationBootstrap() {
    if (this.config.pollIntervalMs <= 0) return;
    this.inBackground(this.github.syncWebhookUrl());
    this.timer = new PollSchedule(this.config, this.github).start(() => this.syncAll(), (m) => this.log.warn(`Sync failed: ${m}`));
  }

  async onApplicationShutdown() {
    clearInterval(this.timer);
    for (const t of this.throttle.values()) clearTimeout(t.timer);
    await this.whenIdle(); // let a running sync finish rather than cut it off mid-way
  }

  /** Resolves once all sync work queued so far has finished. */
  whenIdle(): Promise<void> {
    return this.queue.idle();
  }

  /** Completes "Connect GitHub": fetches the new App's credentials, then replaces any previous App. */
  async connectApp(code: string): Promise<{ id: number; slug: string; owner: string }> {
    const conversion = await this.github.convertManifest(code);
    await this.queue.run(() => this.github.storeApp(conversion));
    return { id: conversion.id, slug: conversion.slug, owner: conversion.owner.login };
  }

  disconnectApp(): Promise<void> {
    return this.queue.run(() => this.github.disconnect());
  }

  /** For callers that should not wait: errors are logged, and the next poll retries. */
  inBackground(work: Promise<unknown>): void {
    work.catch((e) => this.log.error(e));
  }


  syncAll(): Promise<void> {
    return this.queue.coalesce('all', async () => {
      if (!this.github.hasApp()) return;
      // Only the App's name and links depend on this, so a failure must not hold up the repositories.
      await this.github.syncApp().catch((e) => this.log.warn(`Reading the GitHub App failed: ${(e as Error).message}`));
      const remote = await this.github.api.paginate<GhInstallation[], GhInstallation>(
        '/app/installations',
        this.github.appAuth(),
        (page) => page,
      );
      const ids = remote.map((i) => i.id);
      this.db
        .delete(installations)
        .where(ids.length ? notInArray(installations.id, ids) : undefined)
        .run();
      for (const inst of remote) {
        // One failing installation (e.g. new permissions awaiting approval) must not hold up the others.
        await this.reconcileInstallation(inst).catch((e) =>
          this.log.warn(`Sync of installation ${inst.id} (${inst.account?.login}) failed: ${(e as Error).message}`),
        );
      }
    });
  }

  /** Syncs one installation, verifying with GitHub that it belongs to this App (the id may come from a URL). */
  syncInstallation(id: number): Promise<void> {
    return this.queue.coalesce(`installation:${id}`, async () => {
      const inst = await orNull(this.github.api.request<GhInstallation>('GET', `/app/installations/${id}`, { auth: this.github.appAuth() }));
      if (inst) await this.reconcileInstallation(inst);
      else this.forgetInstallation(id); // not (or no longer) this App's
    });
  }

  /**
   * A sync for an untrusted trigger (the public setup URL): a known installation is re-synced, anything
   * else gets the full sync, which lists this App's installations from GitHub, so the id is never trusted.
   * At most one run per target every 30 seconds; a request inside that window is deferred to its end, once.
   * Coalescing alone is not enough here: anyone can call the URL in a loop.
   */
  requestSync(installationId: number): void {
    const known =
      Number.isSafeInteger(installationId) &&
      this.db.select({ id: installations.id }).from(installations).where(eq(installations.id, installationId)).get() !== undefined;
    const key = known ? `installation:${installationId}` : 'all';
    const run = () => {
      this.throttle.set(key, { lastRun: Date.now() });
      this.inBackground(known ? this.syncInstallation(installationId) : this.syncAll());
    };
    const t = this.throttle.get(key);
    if (t?.timer) return;
    const wait = (t?.lastRun ?? 0) + 30_000 - Date.now();
    if (wait <= 0) return run();
    const timer = setTimeout(run, wait);
    timer.unref();
    this.throttle.set(key, { lastRun: t!.lastRun, timer });
  }

  removeInstallation(id: number): Promise<void> {
    return this.queue.run(() => this.forgetInstallation(id));
  }

  /**
   * Asks spar to open the setup PR again, e.g. after it was closed. Marks the repository pending right away,
   * so the dashboard shows it, and lets the normal sync of its installation do the rest in the background.
   * This is the one write outside the queue; setState's status check stops an older sync overwriting it.
   */
  retrySetup(repoId: number): boolean {
    const repo = this.db
      .update(repositories)
      .set({ setupStatus: 'pending', setupError: null })
      .where(eq(repositories.id, repoId))
      .returning({ installationId: repositories.installationId })
      .get();
    if (repo) this.inBackground(this.syncInstallation(repo.installationId));
    return repo !== undefined;
  }

  private forgetInstallation(id: number): void {
    this.db.delete(installations).where(eq(installations.id, id)).run();
    this.github.forgetToken(id);
  }

  private async reconcileInstallation(inst: GhInstallation): Promise<void> {
    const values = {
      accountLogin: inst.account?.login ?? 'unknown',
      accountType: inst.account?.type ?? 'unknown',
      repositorySelection: inst.repository_selection,
      suspended: inst.suspended_at !== null,
    };
    this.db
      .insert(installations)
      .values({ id: inst.id, ...values })
      .onConflictDoUpdate({ target: installations.id, set: values })
      .run();
    if (values.suspended) return;

    const remote = await this.github.api.paginate<{ repositories: GhRepository[] }, GhRepository>(
      '/installation/repositories',
      await this.github.installationAuth(inst.id),
      (page) => page.repositories,
    );

    const ids = remote.map((r) => r.id);
    // One transaction, so one commit for the whole repository list instead of one per row.
    this.db.transaction((tx) => {
      tx.delete(repositories)
        .where(and(eq(repositories.installationId, inst.id), ids.length ? notInArray(repositories.id, ids) : undefined))
        .run();
      const assetOf = new Map(
        tx.select({ id: repositories.id, assetId: repositories.assetId }).from(repositories).where(inArray(repositories.id, ids.length ? ids : [-1])).all().map((r) => [r.id, r.assetId]),
      );
      for (const r of remote) {
        const values = {
          installationId: inst.id,
          fullName: r.full_name,
          defaultBranch: r.default_branch,
          private: r.private,
          archived: r.archived,
        };
        const assetId = assetOf.get(r.id);
        if (assetId === undefined) {
          // A new repository: it becomes an asset, unassigned until someone adds it to a project.
          const asset = tx.insert(assets).values({ type: 'repository', name: r.full_name }).returning({ id: assets.id }).get();
          tx.insert(repositories).values({ id: r.id, assetId: asset.id, ...values }).run();
        } else {
          tx.update(repositories).set(values).where(eq(repositories.id, r.id)).run();
          tx.update(assets).set({ name: r.full_name }).where(eq(assets.id, assetId)).run(); // follows renames
        }
      }
    });

    // An installed workflow that differs from what spar writes now (new release, new time zone) gets an update PR.
    const options = this.setupOptions();
    for (const repo of this.db
      .select()
      .from(repositories)
      .where(and(eq(repositories.installationId, inst.id), eq(repositories.setupStatus, 'installed')))
      .all()) {
      if (repo.workflowHash !== expectedWorkflow(repo, options).hash) this.setState(repo, { setupStatus: 'pending' });
    }

    const work = this.db
      .select()
      .from(repositories)
      .where(
        and(
          eq(repositories.installationId, inst.id),
          inArray(repositories.setupStatus, ['pending', 'pr_open', 'pr_closed']),
        ),
      )
      .all();
    for (const repo of work) {
      if (!(await this.advanceSetup(repo))) {
        this.log.warn(`GitHub rate limit reached; spar continues setting up ${inst.account?.login} on the next sync.`);
        return;
      }
    }
  }

  /** Moves one repository's setup forward. Returns false when GitHub rate-limited spar, so the caller stops for now. */
  private async advanceSetup(repo: Repository): Promise<boolean> {
    if (repo.setupStatus === 'pending' && repo.archived) {
      // Stays pending: if the repository is unarchived, the next sync opens the PR.
      this.setState(repo, { setupError: 'The repository is archived, so spar cannot open a PR.' });
      return true;
    }
    try {
      // Fetched per repository: a sync over many repositories can outlive one cached token.
      const auth = await this.github.installationAuth(repo.installationId);
      if (repo.setupStatus === 'pending') {
        this.setState(
          repo,
          await openSetupPr(this.github.api, auth, repo, this.setupOptions()),
        );
        await sleep(this.writePauseMs);
      } else if (repo.setupPrNumber) {
        this.setState(repo, await checkSetupPr(this.github.api, auth, repo));
      }
      return true;
    } catch (e) {
      if (e instanceof GitHubError && e.rateLimited) return false;
      const message = e instanceof Error ? e.message : String(e);
      this.log.warn(`Setup for ${repo.fullName} failed: ${message}`);
      // The status stays as it was, so the next sync tries again; the error is shown until then.
      this.setState(repo, { setupError: message });
      return true;
    }
  }

  private setupOptions(): SetupOptions {
    return { actionRef: this.config.actionRef, serverUrl: this.config.url, timeZone: this.config.timeZone };
  }

  /** Writes only if the status is still what was read, so a slower, older sync never overwrites a newer one. */
  private setState(repo: Repository, state: Partial<SetupState>): void {
    this.db
      .update(repositories)
      // Once the workflow is on the default branch the repository is active, and stays so during later updates.
      .set(state.setupStatus === 'installed' ? { ...state, active: true } : state)
      .where(and(eq(repositories.id, repo.id), eq(repositories.setupStatus, repo.setupStatus)))
      .run();
  }
}
