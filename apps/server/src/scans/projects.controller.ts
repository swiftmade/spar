import { ConflictException, Controller, Delete, Get, HttpCode, Inject, NotFoundException, Param, Patch, Post, Put, Query, Body } from '@nestjs/common';
import { and, asc, count, eq, inArray, isNotNull, max, notInArray } from 'drizzle-orm';
import { z } from 'zod';
import { DB, type Db } from '../db/db.module.js';
import { assetProjects, assets, domainIcons, domains, findings, hosts, FINDING_STATUSES, LICENSE_USES, OTHER_EVENTS, projects, repositories, scanRuns } from '../db/schema.js';
import { parseBody } from '../validation.js';
import { knownLicense } from '../licenses/policy.js';
import { LicensesService } from '../licenses/licenses.service.js';
import { groupFixes } from './fixes.js';
import { IssuesService, ALL, UNASSIGNED } from './issues.service.js';

const licenseList = z.array(z.string().trim().min(1).max(100)).max(100).transform((list, ctx) =>
  [...new Set(list.map((entry) => {
    const known = knownLicense(entry);
    if (!known) ctx.addIssue({ code: 'custom', message: `“${entry}” is not a license spar knows. Use SPDX names, like GPL-3.0-only, or GPL for all of them.` });
    return known ?? entry;
  }))],
);
const licensesBody = z
  .object({ use: z.enum(LICENSE_USES), allowed: licenseList, denied: licenseList })
  .refine((b) => !b.allowed.some((l) => b.denied.includes(l)), 'A license cannot be both allowed and not allowed.');
const projectBody = z.object({ name: z.string().trim().min(1, 'Give the project a name').max(80) });
const assetIds = z.array(z.number().int()).max(10_000);
const newProjectBody = projectBody.extend({ assetIds: assetIds.default([]) });
const assetsBody = z.object({ assetIds });
const statusQuery = z.enum([...FINDING_STATUSES, 'auto']).catch('open');
const projectParam = z.union([z.literal(UNASSIGNED), z.literal(ALL), z.coerce.number().int().positive()]);

/** Projects: what teams care about, and the assets behind each. An asset can be in several projects, or none. */
@Controller('api/projects')
export class ProjectsController {
  constructor(
    @Inject(DB) private readonly db: Db,
    private readonly issues: IssuesService,
    private readonly licenses: LicensesService,
  ) {}

  /** Everything the dashboard needs: each project with its assets and open issues, plus unassigned assets. */
  @Get()
  list() {
    const { total, perProject, perAsset, exploitedProjects } = this.issues.summary();
    const repoByAsset = new Map(
      this.db
        .select({
          assetId: repositories.assetId,
          setupStatus: repositories.setupStatus,
          setupPrUrl: repositories.setupPrUrl,
          setupError: repositories.setupError,
          active: repositories.active,
          archived: repositories.archived,
        })
        .from(repositories)
        .all()
        .map((r) => [r.assetId, r]),
    );
    const lastScan = new Map(
      this.db
        .select({ assetId: scanRuns.assetId, at: max(scanRuns.completedAt) })
        .from(scanRuns)
        .where(and(eq(scanRuns.status, 'ingested'), notInArray(scanRuns.event, OTHER_EVENTS)))
        .groupBy(scanRuns.assetId)
        .all()
        .map((r) => [r.assetId, r.at]),
    );
    // Runs that left nothing usable, newest last. A cancelled run is followed by the one that replaced it.
    const failedRun = new Map(
      this.db
        .select({ assetId: scanRuns.assetId, url: scanRuns.htmlUrl, note: scanRuns.note, status: scanRuns.status })
        .from(scanRuns)
        .where(and(inArray(scanRuns.status, ['failed', 'no_results']), notInArray(scanRuns.event, OTHER_EVENTS)))
        .orderBy(asc(scanRuns.id))
        .all()
        .filter((r) => !r.note?.includes('(cancelled)'))
        .map((r) => [r.assetId, { url: r.url, note: r.status === 'failed' ? r.note : null }]),
    );
    const domainByAsset = new Map(
      this.db
        .select({ assetId: domains.assetId, verifiedAt: domains.verifiedAt, lastCheckedAt: domains.lastCheckedAt, lastError: domains.lastError, incomplete: domains.incomplete })
        .from(domains)
        .all()
        .map((d) => [d.assetId, d]),
    );
    const hostByAsset = new Map(
      this.db
        .select({ assetId: hosts.assetId, lastReportAt: hosts.lastReportAt })
        .from(hosts)
        .all()
        .map((h) => [h.assetId, h]),
    );
    const icons = new Map(this.db.select({ assetId: domainIcons.assetId, hash: domainIcons.hash }).from(domainIcons).all().map((i) => [i.assetId, i.hash]));
    const statements = this.db.select({ assetId: findings.assetId, n: count() }).from(findings).where(and(eq(findings.status, 'ignored'), isNotNull(findings.justification))).groupBy(findings.assetId).all();
    const notAffected = new Map(statements.map((s) => [s.assetId, s.n]));
    const membership = Map.groupBy(this.db.select().from(assetProjects).all(), (m) => m.projectId);
    const assetRows = this.db.select().from(assets).orderBy(asc(assets.name)).all().map((a) => ({
      id: a.id,
      type: a.type,
      name: a.name,
      /** Domains: the favicon's version, for /api/domains/:id/icon?v=…; null without one. */
      icon: icons.get(a.id) ?? null,
      openIssues: perAsset.get(a.id) ?? {},
      /** Vulnerabilities someone said do not affect it: what its VEX has to say. */
      notAffected: notAffected.get(a.id) ?? 0,
      lastScanAt: lastScan.get(a.id) ?? domainByAsset.get(a.id)?.lastCheckedAt ?? hostByAsset.get(a.id)?.lastReportAt ?? null,
      repository: repoByAsset.get(a.id) ?? null,
      /** Why a repository has no first scan yet, when one ran and failed. */
      failedRun: lastScan.has(a.id) ? null : (failedRun.get(a.id) ?? null),
      domain: domainOf(domainByAsset.get(a.id)),
      host: hostByAsset.has(a.id) ? hostState(hostByAsset.get(a.id)!.lastReportAt) : null,
    }));
    const byId = new Map(assetRows.map((a) => [a.id, a]));
    const assigned = new Set([...membership.values()].flat().map((m) => m.assetId));
    return {
      total,
      projects: this.db
        .select()
        .from(projects)
        .orderBy(asc(projects.name))
        .all()
        .map((p) => ({
          id: p.id,
          name: p.name,
          licenses: { use: p.licenseUse, allowed: p.licensesAllowed, denied: p.licensesDenied },
          openIssues: perProject.get(p.id) ?? {},
          exploited: exploitedProjects.has(p.id),
          assets: (membership.get(p.id) ?? []).map((m) => byId.get(m.assetId)!).sort((a, b) => a.name.localeCompare(b.name)),
        })),
      unassigned: { openIssues: perProject.get(UNASSIGNED) ?? {}, exploited: exploitedProjects.has(UNASSIGNED), assets: assetRows.filter((a) => !assigned.has(a.id)) },
    };
  }

  @Post()
  create(@Body() body: unknown) {
    const { name, assetIds } = parseBody(newProjectBody, body);
    const project = this.unique(() =>
      this.db.transaction((tx) => {
        const row = tx.insert(projects).values({ name }).returning().get();
        this.link(tx, row.id, assetIds);
        return row;
      }),
    );
    this.licenses.reapply(assetIds);
    return project;
  }

  @Patch(':id')
  rename(@Param('id') id: string, @Body() body: unknown) {
    const { name } = parseBody(projectBody, body);
    const row = this.unique(() => this.db.update(projects).set({ name }).where(eq(projects.id, Number(id))).returning().get());
    if (!row) throw new NotFoundException();
    return row;
  }

  /** Deletes the project. Its assets stay; any that are in no other project become unassigned. */
  @Delete(':id')
  @HttpCode(204)
  remove(@Param('id') id: string) {
    const members = this.membersOf(Number(id));
    if (!this.db.delete(projects).where(eq(projects.id, Number(id))).run().changes) throw new NotFoundException();
    this.licenses.reapply(members);
  }

  /** Which licenses are a problem in this project; judged again right away for the packages spar knows. */
  @Put(':id/licenses')
  @HttpCode(204)
  setLicenses(@Param('id') id: string, @Body() body: unknown) {
    const { use, allowed, denied } = parseBody(licensesBody, body);
    if (!this.db.update(projects).set({ licenseUse: use, licensesAllowed: allowed, licensesDenied: denied }).where(eq(projects.id, Number(id))).run().changes) throw new NotFoundException();
    this.licenses.reapply(this.membersOf(Number(id)));
  }

  private membersOf(id: number): number[] {
    return this.db.select({ id: assetProjects.assetId }).from(assetProjects).where(eq(assetProjects.projectId, id)).all().map((a) => a.id);
  }

  /** Adds several assets at once: all of them, or none. */
  @Post(':id/assets')
  @HttpCode(204)
  addAssets(@Param('id') id: string, @Body() body: unknown) {
    const { assetIds } = parseBody(assetsBody, body);
    if (!this.db.select({ id: projects.id }).from(projects).where(eq(projects.id, Number(id))).get()) throw new NotFoundException();
    this.db.transaction((tx) => this.link(tx, Number(id), assetIds));
    this.licenses.reapply(assetIds);
  }

  /** Servers can be shared by projects. Anything else is in one, so it leaves the project it was in. */
  private link(tx: Pick<Db, 'select' | 'insert' | 'delete'>, projectId: number, assetIds: number[]) {
    const types = new Map(tx.select({ id: assets.id, type: assets.type }).from(assets).all().map((a) => [a.id, a.type]));
    if (assetIds.some((id) => !types.has(id))) throw new NotFoundException('One of these assets is no longer in spar.');
    const single = assetIds.filter((id) => types.get(id) !== 'host');
    tx.delete(assetProjects).where(inArray(assetProjects.assetId, single)).run();
    for (const assetId of assetIds) tx.insert(assetProjects).values({ projectId, assetId }).onConflictDoNothing().run();
  }

  @Put(':id/assets/:assetId')
  @HttpCode(204)
  addAsset(@Param('id') id: string, @Param('assetId') assetId: string) {
    const project = this.db.select({ id: projects.id }).from(projects).where(eq(projects.id, Number(id))).get();
    const asset = this.db.select({ id: assets.id }).from(assets).where(eq(assets.id, Number(assetId))).get();
    if (!project || !asset) throw new NotFoundException();
    this.db.insert(assetProjects).values({ projectId: project.id, assetId: asset.id }).onConflictDoNothing().run();
    this.licenses.reapply([asset.id]);
  }

  @Delete(':id/assets/:assetId')
  @HttpCode(204)
  removeAsset(@Param('id') id: string, @Param('assetId') assetId: string) {
    this.db
      .delete(assetProjects)
      .where(and(eq(assetProjects.projectId, Number(id)), eq(assetProjects.assetId, Number(assetId))))
      .run();
    this.licenses.reapply([Number(assetId)]);
  }

  /** Issues across a project's assets (or across unassigned assets), with the attribution rule applied. */
  @Get(':id/issues')
  projectIssues(@Param('id') id: string, @Query('status') status: string | undefined) {
    const parsed = projectParam.safeParse(id);
    if (!parsed.success) throw new NotFoundException();
    const scope = parsed.data;
    const project = typeof scope === 'number' ? this.db.select({ id: projects.id, name: projects.name }).from(projects).where(eq(projects.id, scope)).get() : null;
    if (typeof scope === 'number' && !project) throw new NotFoundException();
    const { issues, ...counts } = this.issues.page({ assets: this.issues.scopeOf(scope) }, statusQuery.parse(status));
    return { project: project ?? null, issues, ...counts, fixes: groupFixes(issues) };
  }

  private unique<T>(write: () => T): T {
    try {
      return write();
    } catch (e) {
      if (/UNIQUE constraint failed: projects.name/.test((e as Error).message)) throw new ConflictException('A project with that name exists already.');
      throw e;
    }
  }
}

const domainOf = (d: { verifiedAt: Date | null; lastError: string | null; incomplete: unknown[] | null } | undefined) =>
  d ? { verified: !!d.verifiedAt, lastError: d.lastError, incomplete: d.incomplete?.length ?? 0 } : null;

/** The agent reports daily; two days without a report means it stopped, and its findings are going stale. */
const STALE_MS = 2 * 24 * 60 * 60 * 1000;
const hostState = (lastReportAt: Date | null) => ({
  reporting: !!lastReportAt,
  stale: !!lastReportAt && Date.now() - lastReportAt.getTime() > STALE_MS,
});
