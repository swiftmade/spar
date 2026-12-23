import { Inject, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { and, desc, eq, inArray, lt, ne } from 'drizzle-orm';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { releases, type Repository, repositories } from '../db/schema.js';
import { isStatus, orNull } from '../github/github-api.js';
import { GitHubAppService } from '../github/github-app.service.js';
import { WORKFLOW_FILE } from '../github/setup-pr.js';
import { LicensesService } from '../licenses/licenses.service.js';
import { buildSbom } from '../packages/sbom.js';
import type { ScanResults } from '../scans/results.js';

const LISTED = 10;
const GIVE_UP_MS = 24 * 60 * 60 * 1000;

interface GhRelease {
  id: number;
  tag_name: string;
  draft: boolean;
  prerelease: boolean;
  published_at: string | null;
}

export type Release = typeof releases.$inferSelect;

/**
 * An SBOM for every release, of exactly the code that was released. spar runs its workflow on the release's tag
 * (workflow_dispatch takes a tag as well as a branch), so this needs nothing new in the repository, but a tag from
 * before the workflow was added cannot be scanned. Once made, a release's SBOM is never replaced.
 */
@Injectable()
export class ReleasesService {
  private readonly log = new Logger(ReleasesService.name);

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly github: GitHubAppService,
    private readonly licenses: LicensesService,
  ) {}

  list(assetId: number) {
    return this.db
      .select({ id: releases.id, tag: releases.tag, publishedAt: releases.publishedAt, status: releases.status, note: releases.note })
      .from(releases)
      .where(eq(releases.assetId, assetId))
      .orderBy(desc(releases.publishedAt), desc(releases.id))
      .all();
  }

  sbom(assetId: number, id: number): { tag: string; sbom: string } {
    const release = this.find(assetId, id);
    if (!release.sbom) throw new NotFoundException('This release has no SBOM yet.');
    return { tag: release.tag, sbom: release.sbom };
  }

  /** Scans a release spar did not scan by itself, or one that failed. */
  async request(assetId: number, id: number): Promise<void> {
    const release = this.find(assetId, id);
    if (release.status === 'ready' || release.status === 'scanning') return;
    const repo = this.db.select().from(repositories).where(eq(repositories.assetId, assetId)).get();
    if (!repo) throw new NotFoundException();
    await this.start(repo, release, await this.github.installationAuth(repo.installationId));
  }

  /** Lists new releases and scans them. Pre-releases and drafts are left out. */
  async look(repo: Repository, auth: string): Promise<void> {
    const found = await orNull(this.github.api.request<GhRelease[]>('GET', `/repos/${repo.fullName}/releases?per_page=${LISTED}`, { auth }));
    const now = new Date();
    for (const r of found ?? []) {
      if (r.draft || r.prerelease || !r.published_at) continue;
      const publishedAt = new Date(r.published_at);
      const status = repo.releasesSince && publishedAt > repo.releasesSince ? 'pending' : 'listed';
      this.db.insert(releases).values({ id: r.id, assetId: repo.assetId, tag: r.tag_name, publishedAt, status }).onConflictDoNothing().run();
    }
    if (!repo.releasesSince) this.db.update(repositories).set({ releasesSince: now }).where(eq(repositories.id, repo.id)).run();
    this.db
      .update(releases)
      .set({ status: 'failed', note: 'The scan did not finish within a day.' })
      .where(and(eq(releases.assetId, repo.assetId), eq(releases.status, 'scanning'), lt(releases.requestedAt, new Date(now.getTime() - GIVE_UP_MS))))
      .run();
    // One that cannot start now (GitHub is down) stays pending, for the next look.
    for (const release of this.db.select().from(releases).where(and(eq(releases.assetId, repo.assetId), eq(releases.status, 'pending'))).all()) {
      await this.start(repo, release, auth).catch((e) => this.log.warn(`Scanning ${repo.fullName} ${release.tag}: ${(e as Error).message}`));
    }
  }

  /** The release a finished run of spar's workflow on this tag was for, if any. */
  awaiting(assetId: number, tag: string | null): Release | undefined {
    if (!tag) return undefined;
    return this.db
      .select()
      .from(releases)
      .where(and(eq(releases.assetId, assetId), eq(releases.tag, tag), inArray(releases.status, ['scanning', 'failed'])))
      .orderBy(desc(releases.id))
      .get();
  }

  fail(release: Release, note: string): void {
    this.set(release, { status: 'failed', note });
  }

  /** Keeps the release's SBOM, from the results of the scan of its tag. */
  async keep(repo: Repository, release: Release, commit: string, results: ScanResults): Promise<string | null> {
    if (release.commit && release.commit !== commit) {
      const note = `The scan ran on ${commit.slice(0, 7)}, not on ${release.commit.slice(0, 7)}, which the release was made from.`;
      this.fail(release, note);
      return note;
    }
    if (!results.inventory) {
      const note = results.failed.includes('trivy') ? 'trivy did not complete.' : 'The scan found no lockfile, or this tag has a version of spar’s action from before package lists.';
      this.fail(release, note);
      return note;
    }
    const { inventory } = await this.licenses.resolve(results);
    const repository = { name: repo.fullName, url: `${this.config.githubUrl}/${repo.fullName}`, commit, packages: (inventory ?? results.inventory).map((p) => ({ ...p, purl: p.purl ?? null, licenses: p.licenses ?? null })) };
    this.set(release, { status: 'ready', note: null, sbom: JSON.stringify(buildSbom({ name: repo.fullName, repository, release: release.tag }, [repository])) });
    return null;
  }

  private async start(repo: Repository, release: Release, auth: string): Promise<void> {
    const r = `/repos/${repo.fullName}`;
    const tag = release.tag.split('/').map(encodeURIComponent).join('/');
    // Resolves annotated tags to their commit. GitHub answers 422, not 404, for a tag that is not there.
    const commit = await orNull(this.github.api.request<{ sha: string }>('GET', `${r}/commits/refs/tags/${tag}`, { auth }), 422);
    if (!commit) return this.fail(release, 'Its tag no longer exists.');
    try {
      await this.github.api.request('POST', `${r}/actions/workflows/${WORKFLOW_FILE}/dispatches`, { auth, body: { ref: release.tag } });
    } catch (e) {
      // GitHub refuses when the workflow file at that ref is missing or has no manual trigger.
      if (isStatus(e, 422) || isStatus(e, 404)) return this.fail(release, 'spar’s workflow is not in this release: it was tagged before spar was added.');
      throw e;
    }
    this.set(release, { status: 'scanning', note: null, commit: commit.sha, requestedAt: new Date() });
  }

  private set(release: Release, values: Partial<Release>): void {
    this.db.update(releases).set(values).where(and(eq(releases.id, release.id), ne(releases.status, 'ready'))).run();
  }

  private find(assetId: number, id: number): Release {
    const release = this.db.select().from(releases).where(and(eq(releases.assetId, assetId), eq(releases.id, id))).get();
    if (!release) throw new NotFoundException();
    return release;
  }
}
