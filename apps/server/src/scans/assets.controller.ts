import { BadRequestException, Body, Controller, Get, HttpCode, Inject, NotFoundException, Param, ParseIntPipe, Post, Query } from '@nestjs/common';
import { and, desc, eq, notInArray } from 'drizzle-orm';
import { z } from 'zod';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { assetProjects, assets, domains, FINDING_STATUSES, findings, hosts, JUSTIFICATIONS, OTHER_EVENTS, projects, pullRequestReviews, repositories, scanRuns } from '../db/schema.js';
import { DomainsService, verificationRecord } from '../domains/domains.service.js';
import { parseBody } from '../validation.js';
import { IntelService } from './intel.service.js';
import { IssuesService } from './issues.service.js';
import { ScanService } from './scan.service.js';

const issueBody = z.object({ key: z.string().min(1).max(1000) });
const ignoreBody = issueBody.extend({
  reason: z.string().trim().min(3, 'Say why, so others know later').max(500),
  /** The vulnerability does not affect us, and this is why: published in the VEX. */
  justification: z.enum(JUSTIFICATIONS).optional(),
  /** Only these findings of the issue: some of a package's CVEs. */
  findings: z.array(z.number().int()).min(1, 'Pick at least one').max(1000).optional(),
});
const statusQuery = z.enum([...FINDING_STATUSES, 'auto']).catch('open');

/** One asset's page: what it is, its projects, its latest scan, and every issue found on it. */
@Controller('api/assets')
export class AssetsController {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly issues: IssuesService,
    private readonly scans: ScanService,
    private readonly intel: IntelService,
    private readonly domains: DomainsService,
  ) {}

  @Get(':id')
  get(@Param('id', ParseIntPipe) id: number, @Query('status') status: string | undefined) {
    const asset = this.db.select().from(assets).where(eq(assets.id, id)).get();
    if (!asset) throw new NotFoundException();
    const memberOf = this.db
      .select({ id: projects.id, name: projects.name })
      .from(assetProjects)
      .innerJoin(projects, eq(projects.id, assetProjects.projectId))
      .where(eq(assetProjects.assetId, id))
      .all();
    const repo = this.db
      .select({
        id: repositories.id,
        fullName: repositories.fullName,
        defaultBranch: repositories.defaultBranch,
        setupStatus: repositories.setupStatus,
        setupPrUrl: repositories.setupPrUrl,
        setupError: repositories.setupError,
        active: repositories.active,
      })
      .from(repositories)
      .where(eq(repositories.assetId, id))
      .get();
    const lastRun =
      this.db
        .select({
          id: scanRuns.id,
          event: scanRuns.event,
          status: scanRuns.status,
          attempt: scanRuns.attempt,
          note: scanRuns.note,
          findingCount: scanRuns.findingCount,
          htmlUrl: scanRuns.htmlUrl,
          completedAt: scanRuns.completedAt,
        })
        .from(scanRuns)
        .where(and(eq(scanRuns.assetId, id), notInArray(scanRuns.event, OTHER_EVENTS)))
        .orderBy(desc(scanRuns.id))
        .limit(1)
        .get() ?? null;
    const pullRequests = repo
      ? this.db
          .select({
            number: pullRequestReviews.number,
            newCount: pullRequestReviews.newCount,
            fixedCount: pullRequestReviews.fixedCount,
            updatedAt: pullRequestReviews.updatedAt,
          })
          .from(pullRequestReviews)
          .where(eq(pullRequestReviews.repositoryId, repo.id))
          .orderBy(desc(pullRequestReviews.updatedAt))
          .limit(10)
          .all()
          .map((pr) => ({ ...pr, url: `${this.config.githubUrl}/${repo.fullName}/pull/${pr.number}` }))
      : [];
    const domain = this.db.select().from(domains).where(eq(domains.assetId, id)).get();
    const host = this.db
      .select({ lastReportAt: hosts.lastReportAt, agentVersion: hosts.agentVersion, facts: hosts.facts, maintenance: hosts.maintenance })
      .from(hosts)
      .where(eq(hosts.assetId, id))
      .get();
    return {
      asset: { id: asset.id, type: asset.type, name: asset.name, projects: memberOf },
      repository: repo ?? null,
      domain: domain
        ? {
            hostname: domain.hostname,
            verified: !!domain.verifiedAt,
            record: domain.verifiedAt ? null : verificationRecord(domain.hostname, domain.verificationToken),
            lastCheckedAt: domain.lastCheckedAt,
            lastError: domain.lastError,
          }
        : null,
      host: host ? { ...host, timeZone: this.config.timeZone } : null,
      lastRun,
      /** A scan or check is waiting or running. */
      scanning: this.domains.isChecking(id) || this.scans.isScanning(id),
      pullRequests,
      intelError: this.intel.lastError,
      packagesUncheckedSince: asset.packagesUncheckedSince,
      ...this.issues.page({ asset: id }, statusQuery.parse(status)),
    };
  }

  /**
   * Scans the asset now. Repositories: through their workflow, collected when it finishes. Domains: once
   * verified, spar checks them itself; the response comes back right away and the check finishes later.
   */
  @Post(':id/scan')
  @HttpCode(202)
  async scan(@Param('id', ParseIntPipe) id: number) {
    const domain = this.db.select({ verifiedAt: domains.verifiedAt }).from(domains).where(eq(domains.assetId, id)).get();
    if (domain) {
      if (!domain.verifiedAt) throw new BadRequestException('Verify the domain first.');
      void this.domains.check(id).catch(() => undefined); // failures are recorded on the domain
      return;
    }
    const repo = this.db.select({ id: repositories.id }).from(repositories).where(eq(repositories.assetId, id)).get();
    if (!repo) throw new BadRequestException('This asset cannot be scanned on demand.');
    await this.scans.scanNow(repo.id);
  }

  /** Ignores an issue: a package's CVEs share one decision, unless only some of them are given. */
  @Post(':id/issues/ignore')
  ignore(@Param('id', ParseIntPipe) id: number, @Body() body: unknown) {
    const { key, reason, justification, findings: only } = parseBody(ignoreBody, body);
    if (justification && !this.inPackageOfRepository(id, key)) throw new BadRequestException('Only a vulnerable package in a repository can be marked as not affecting you.');
    if (!this.issues.setStatus(id, key, 'open', { status: 'ignored', ignoredReason: reason, justification: justification ?? null, ignoredAt: new Date() }, only)) throw new NotFoundException();
  }

  private inPackageOfRepository(assetId: number, key: string): boolean {
    return !!this.db
      .select({ id: findings.id })
      .from(findings)
      .innerJoin(repositories, eq(repositories.assetId, findings.assetId))
      .where(and(eq(findings.assetId, assetId), eq(findings.issueKey, key), eq(findings.kind, 'dependency')))
      .get();
  }
}
