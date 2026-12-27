import { BadRequestException, Inject, Injectable, Logger, type OnApplicationBootstrap, type OnApplicationShutdown } from '@nestjs/common';
import { and, eq, inArray, max, notInArray } from 'drizzle-orm';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { OTHER_EVENTS, type Repository, repositories, scanRuns } from '../db/schema.js';
import { orNull } from '../github/github-api.js';
import { SerialQueue } from '../serial-queue.js';
import { PollSchedule } from '../github/poll-schedule.js';
import { GitHubAppService } from '../github/github-app.service.js';
import { WORKFLOW_FILE } from '../github/setup-pr.js';
import { type PrRun, ReviewService } from '../reviews/review.service.js';
import { AlertsService } from '../alerts/alerts.service.js';
import { OsvService } from '../advisories/osv.service.js';
import { LicensesService } from '../licenses/licenses.service.js';
import { ReleasesService } from '../releases/releases.service.js';
import { FindingsStore } from './findings-store.js';
import { IntelService } from './intel.service.js';
import { HISTORY_TOOL, parseArtifact, type ScanResults } from './results.js';

const ARTIFACT = 'spar-results';
const MAX_RUN_PAGES = 5;
const MAX_ARTIFACT_BYTES = 50 * 1024 * 1024;
/** GitHub can leave a run queued for long; after this, Scan now may be used again. */
const SCAN_GIVE_UP_MS = 60 * 60 * 1000;
/** How often to look for the results of a scan someone started and is probably waiting for. */
const SCAN_FOLLOW_MS = 15 * 1000;
/** Events whose runs scan the default branch as it is: the only runs that update findings for now. */
const BRANCH_EVENTS = new Set(['push', 'schedule', 'workflow_dispatch']);

const HISTORY_MISSED = {
  shallow: 'Git history was not searched for secrets: the workflow does not check it out in full. Merge spar’s update PR to change that.',
  failed: 'Searching git history for secrets failed or took too long. The run on GitHub says more.',
};
const missed = (r: ScanResults) => (r.historyMissed ? HISTORY_MISSED[r.historyMissed] : null);

interface GhRun extends PrRun {
  event: string;
  conclusion: string | null;
  run_attempt?: number;
}

/**
 * Collects scan results: finds completed runs of spar's workflow and downloads their `spar-results`
 * artifact through the GitHub API. spar pulls instead of CI pushing, so it works when spar is not reachable
 * from the internet. Triggered by the `workflow_run` webhook when spar can receive webhooks, and by polling.
 */
@Injectable()
export class ScanService implements OnApplicationBootstrap, OnApplicationShutdown {
  private readonly log = new Logger(ScanService.name);
  private readonly queue = new SerialQueue();
  private timer?: NodeJS.Timeout;
  private followTimer?: NodeJS.Timeout;
  /** Scans started with Scan now whose results are not in yet: when each was asked for, by asset. */
  private readonly requested = new Map<number, number>();

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly github: GitHubAppService,
    private readonly intel: IntelService,
    private readonly reviews: ReviewService,
    private readonly store: FindingsStore,
    private readonly osv: OsvService,
    private readonly licenses: LicensesService,
    private readonly alerts: AlertsService,
    private readonly releases: ReleasesService,
  ) {}

  onApplicationBootstrap() {
    this.timer = new PollSchedule(this.config, this.github).start(() => this.collectAll(), (m) => this.log.warn(`Collecting scans failed: ${m}`));
    if (this.config.pollIntervalMs > 0) {
      this.followTimer = setInterval(() => void this.collectRequested(), SCAN_FOLLOW_MS);
      this.followTimer.unref();
    }
  }

  async onApplicationShutdown() {
    clearInterval(this.timer);
    clearInterval(this.followTimer);
    await this.queue.idle();
  }

  /** Checks every repository where spar's workflow is active for new completed runs. */
  async collectAll(): Promise<void> {
    if (!this.github.hasApp()) return;
    const repos = this.db.select({ id: repositories.id }).from(repositories).where(eq(repositories.active, true)).all();
    for (const { id } of repos) await this.collect(id).catch((e) => this.log.warn(`Collecting scans failed: ${(e as Error).message}`));
  }

  /**
   * Looks for the results of scans started with Scan now. The webhook alone is not enough: when it is missed, or
   * comes before GitHub lists the run as completed, the next poll can be an hour away.
   */
  async collectRequested(): Promise<void> {
    const waiting = [...this.requested.keys()].filter((assetId) => this.isScanning(assetId));
    if (waiting.length === 0) return;
    const repos = this.db.select({ id: repositories.id }).from(repositories).where(inArray(repositories.assetId, waiting)).all();
    for (const { id } of repos) await this.collect(id).catch((e) => this.log.warn(`Collecting scans failed: ${(e as Error).message}`));
  }

  /** Collects a repository's new runs. One collection at a time; a request while one waits joins it. */
  collect(repositoryId: number): Promise<void> {
    return this.queue.coalesce(String(repositoryId), () => this.collectNow(repositoryId));
  }

  /** Whether a scan started with Scan now is still on its way. A run that never reports back stops counting after a while. */
  isScanning(assetId: number): boolean {
    return Date.now() - (this.requested.get(assetId) ?? 0) < SCAN_GIVE_UP_MS;
  }

  /**
   * Starts a scan of the default branch now, through workflow_dispatch, unless one is on its way. Results are
   * collected when it completes.
   */
  async scanNow(repositoryId: number): Promise<void> {
    const repo = this.findRepository(repositoryId);
    if (!repo) throw new BadRequestException('Unknown repository.');
    if (!repo.active) {
      throw new BadRequestException("spar's workflow is not on this repository's default branch yet: merge the setup PR first.");
    }
    if (this.isScanning(repo.assetId)) return;
    this.requested.set(repo.assetId, Date.now());
    try {
      await this.github.api.request('POST', `/repos/${repo.fullName}/actions/workflows/${WORKFLOW_FILE}/dispatches`, {
        auth: await this.github.installationAuth(repo.installationId),
        body: { ref: repo.defaultBranch },
      });
    } catch (e) {
      this.requested.delete(repo.assetId);
      throw e;
    }
  }

  private findRepository(id: number): Repository | undefined {
    return this.db.select().from(repositories).where(eq(repositories.id, id)).get();
  }

  private async collectNow(repositoryId: number): Promise<void> {
    const repo = this.findRepository(repositoryId);
    if (!repo) return;
    const auth = await this.github.installationAuth(repo.installationId);

    // Newest first: page back until a page holds a run spar already has, so a busy repository cannot push
    // a default-branch scan past the first page. Capped, so a first sync does not walk the whole history.
    const fresh: GhRun[] = [];
    for (let page = 1; page <= MAX_RUN_PAGES; page++) {
      const runs = (
        await orNull(
          this.github.api.request<{ workflow_runs: GhRun[] }>(
            'GET',
            `/repos/${repo.fullName}/actions/workflows/${WORKFLOW_FILE}/runs?status=completed&per_page=50&page=${page}`,
            { auth },
          ),
        )
      )?.workflow_runs;
      if (!runs) return; // 404: the workflow is not on the default branch (any more)
      // The runs of this page spar already has, with the attempt it collected: a re-run keeps its id but has new results.
      const known = new Map(
        runs.length
          ? this.db
              .select({ id: scanRuns.id, attempt: scanRuns.attempt })
              .from(scanRuns)
              .where(inArray(scanRuns.id, runs.map((r) => r.id)))
              .all()
              .map((r) => [r.id, r.attempt])
          : [],
      );
      fresh.push(...runs.filter((r) => !known.has(r.id) || (r.run_attempt ?? 1) > known.get(r.id)!));
      if (runs.length < 50 || known.size > 0) break;
    }
    for (const run of fresh.sort((a, b) => a.id - b.id)) await this.ingest(repo, run, auth);
    if (repo.active) await this.releases.look(repo, auth);
  }

  private async ingest(repo: Repository, run: GhRun, auth: string): Promise<void> {
    let superseded = false;
    const record = (status: (typeof scanRuns.$inferInsert)['status'], note: string | null, findingCount: number | null = null) => {
      if (superseded) [status, note] = ['skipped', ['A newer scan was already applied.', note].filter(Boolean).join(' ')];
      if (release && status !== 'ingested') this.releases.fail(release, note ?? 'The scan failed.');
      const values = { status, note, findingCount, attempt: run.run_attempt ?? 1, completedAt: new Date(run.updated_at) };
      this.db
        .insert(scanRuns)
        .values({ id: run.id, assetId: repo.assetId, event: release ? 'release' : run.event, branch: run.head_branch, headSha: run.head_sha, htmlUrl: run.html_url, ...values })
        .onConflictDoUpdate({ target: scanRuns.id, set: values })
        .run();
      if (run.event === 'workflow_dispatch' && run.head_branch === repo.defaultBranch) this.requested.delete(repo.assetId);
    };

    const pullRequest = run.event === 'pull_request';
    const release = run.event === 'workflow_dispatch' && run.head_branch !== repo.defaultBranch ? this.releases.awaiting(repo.assetId, run.head_branch) : undefined;
    if (!pullRequest && !release) {
      if (run.head_branch !== repo.defaultBranch || !BRANCH_EVENTS.has(run.event)) {
        return void record('skipped', 'Only scans of the default branch and of pull requests are used.');
      }
      const newest = this.db
        .select({ id: max(scanRuns.id) })
        .from(scanRuns)
        .where(and(eq(scanRuns.assetId, repo.assetId), eq(scanRuns.status, 'ingested'), notInArray(scanRuns.event, OTHER_EVENTS)))
        .get()?.id;
      superseded = !!newest && run.id < newest;
      // Only weekly scans look at git history, which takes long and is no less true once a newer scan was applied.
      if (superseded && run.event !== 'schedule') return void record('skipped', null);
    }

    const { artifacts } = await this.github.api.request<{
      artifacts: Array<{ id: number; size_in_bytes: number; expired: boolean }>;
    }>('GET', `/repos/${repo.fullName}/actions/runs/${run.id}/artifacts?name=${ARTIFACT}`, { auth });
    const artifact = artifacts.find((a) => !a.expired);
    if (!artifact) return void record('no_results', `The run (${run.conclusion}) left no ${ARTIFACT} artifact.`);
    if (artifact.size_in_bytes > MAX_ARTIFACT_BYTES) return void record('failed', 'The results artifact is over 50 MB.');

    // A failed download (GitHub, network, timeout) throws and leaves the run unrecorded, so the next poll
    // retries it. Only results spar cannot read are recorded as failed: downloading them again would not help.
    const zip = await this.github.api.download(`/repos/${repo.fullName}/actions/artifacts/${artifact.id}/zip`, auth, MAX_ARTIFACT_BYTES);
    let results: ScanResults;
    try {
      results = parseArtifact(zip);
    } catch (e) {
      return void record('failed', `spar could not read the results: ${(e as Error).message}`);
    }

    if (release) return void record('ingested', await this.releases.keep(repo, release, run.head_sha, results));
    if (superseded) {
      const { history, historyMissed } = results;
      if (history || historyMissed) this.store.apply(repo.assetId, { completed: history ? [HISTORY_TOOL] : [], failed: [], findings: [], history, historyMissed }, new Date(run.updated_at), run.id);
      return void record('skipped', results.history ? 'Only its look at git history was used.' : missed(results));
    }

    // Dependencies matched the same way on PRs and the default branch, so a PR review compares like with like.
    results = await this.licenses.resolve(await this.osv.resolve(results), repo.assetId);
    if (pullRequest) {
      // A PR scan reviews the PR; only default-branch scans change the repository's findings.
      return void record('ingested', await this.reviews.review(repo, run, results, auth), results.findings.length);
    }
    const applied = this.store.apply(repo.assetId, results, new Date(run.updated_at), run.id);
    record(
      'ingested',
      [results.failed.length > 0 && `Did not complete: ${results.failed.join(', ')}. Their earlier findings were kept open.`, missed(results)].filter(Boolean).join(' ') || null,
      results.findings.length,
    );
    void this.alerts.afterApply(repo.assetId, applied).catch((e) => this.log.warn(`Alerts failed: ${(e as Error).message}`));
  }
}
