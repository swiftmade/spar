import { Controller, Get, Header, HttpCode, Inject, NotFoundException, Param, ParseIntPipe, Post, Res } from '@nestjs/common';
import { and, asc, desc, eq, inArray, ne, notInArray } from 'drizzle-orm';
import type { Response } from 'express';
import { osvEcosystem } from '../advisories/ecosystems.js';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { assets, findings, OTHER_EVENTS, packages, projects, repositories, scanRuns } from '../db/schema.js';
import { copyleftOf } from '../licenses/spdx.js';
import { ReleasesService } from '../releases/releases.service.js';
import { IssuesService } from '../scans/issues.service.js';
import { buildSbom, refOf, type SbomRepository } from './sbom.js';
import { buildVex, type VexFinding } from './vex.js';

type Repository = SbomRepository & { assetId: number };

const SBOM_TYPE = 'application/vnd.cyclonedx+json; version=1.6';

/** What repositories are made of: each package with its version and license, and the same as an SBOM to hand over. */
@Controller('api')
export class PackagesController {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly issues: IssuesService,
    private readonly releases: ReleasesService,
  ) {}

  @Get('assets/:id/packages')
  list(@Param('id', ParseIntPipe) id: number) {
    if (!this.db.select({ id: assets.id }).from(assets).where(eq(assets.id, id)).get()) throw new NotFoundException();
    return this.db
      .select()
      .from(packages)
      .where(eq(packages.assetId, id))
      .orderBy(asc(packages.name), asc(packages.version))
      .all()
      .map(({ id, type, target, name, version, direct, dev, licenses }) => ({ id, type, target, name, version, direct, dev, licenses, copyleft: copyleftOf(licenses ?? [], osvEcosystem(type)) }));
  }

  @Get('assets/:id/sbom')
  @Header('content-type', SBOM_TYPE)
  assetSbom(@Param('id', ParseIntPipe) id: number, @Res({ passthrough: true }) res: Response) {
    const { name, sbom } = this.ofAsset(id);
    download(res, name);
    return sbom;
  }

  /** Which vulnerabilities in the SBOM's packages do not affect this repository, and why. */
  @Get('assets/:id/vex')
  @Header('content-type', SBOM_TYPE)
  assetVex(@Param('id', ParseIntPipe) id: number, @Res({ passthrough: true }) res: Response) {
    const { name, sbom, repositories } = this.ofAsset(id);
    download(res, `${name}.vex`);
    return buildVex(sbom, this.vulnerabilities(repositories));
  }

  @Get('assets/:id/releases')
  releasesOf(@Param('id', ParseIntPipe) id: number) {
    return this.releases.list(id);
  }

  /** The SBOM kept for a release: always the same document. */
  @Get('assets/:id/releases/:release/sbom')
  @Header('content-type', SBOM_TYPE)
  releaseSbom(@Param('id', ParseIntPipe) id: number, @Param('release', ParseIntPipe) release: number, @Res({ passthrough: true }) res: Response) {
    const { tag, sbom } = this.releases.sbom(id, release);
    const asset = this.db.select({ name: assets.name }).from(assets).where(eq(assets.id, id)).get()!;
    download(res, `${asset.name}-${tag}`);
    return sbom;
  }

  @Post('assets/:id/releases/:release/scan')
  @HttpCode(202)
  scanRelease(@Param('id', ParseIntPipe) id: number, @Param('release', ParseIntPipe) release: number) {
    return this.releases.request(id, release);
  }

  @Get('projects/:id/sbom')
  @Header('content-type', SBOM_TYPE)
  projectSbom(@Param('id', ParseIntPipe) id: number, @Res({ passthrough: true }) res: Response) {
    const { name, sbom } = this.ofProject(id);
    download(res, name);
    return sbom;
  }

  @Get('projects/:id/vex')
  @Header('content-type', SBOM_TYPE)
  projectVex(@Param('id', ParseIntPipe) id: number, @Res({ passthrough: true }) res: Response) {
    const { name, sbom, repositories } = this.ofProject(id);
    download(res, `${name}.vex`);
    return buildVex(sbom, this.vulnerabilities(repositories));
  }

  private ofAsset(id: number) {
    const [repository] = this.repositories([id]);
    if (!repository?.packages) throw new NotFoundException('spar has no package list for this yet. It comes with the first scan that finds a lockfile.');
    return { name: repository.name, sbom: buildSbom({ name: repository.name, repository }, [repository]), repositories: [repository] };
  }

  private ofProject(id: number) {
    const project = this.db.select().from(projects).where(eq(projects.id, id)).get();
    if (!project) throw new NotFoundException();
    const repositories = this.repositories(this.issues.scopeOf(id));
    if (!repositories.some((r) => r.packages)) throw new NotFoundException('spar has no package lists for this project yet. They come with the first scans.');
    return { name: project.name, sbom: buildSbom({ name: project.name }, repositories), repositories };
  }

  /** What is known about the packages these repositories have now: an ignored finding outlives its package. */
  private vulnerabilities(of: Repository[]): VexFinding[] {
    if (of.length === 0) return [];
    const place = (target: string | null, name: unknown, version: unknown) => `${target}\0${String(name)}\0${String(version)}`;
    const byAsset = new Map(of.map((r) => [r.assetId, { name: r.name, refs: new Map((r.packages ?? []).map((p) => [place(p.target, p.name, p.version), refOf(p)])) }]));
    return this.db
      .select()
      .from(findings)
      .where(and(inArray(findings.assetId, [...byAsset.keys()]), eq(findings.kind, 'dependency'), ne(findings.status, 'fixed')))
      .all()
      .flatMap((f) => {
        const repository = byAsset.get(f.assetId)!;
        const ref = repository.refs.get(place(f.file, f.details.package, f.details.installedVersion));
        if (!ref || !f.vulnerabilityId) return [];
        const claimed = f.status === 'ignored' && f.justification !== null;
        return [{ ref, repository: repository.name, vulnerabilityId: f.vulnerabilityId, justification: claimed ? f.justification : null, reason: f.ignoredReason, at: f.ignoredAt }];
      });
  }

  private repositories(assetIds: number[]): Repository[] {
    if (assetIds.length === 0) return [];
    const inventory = Map.groupBy(this.db.select().from(packages).where(inArray(packages.assetId, assetIds)).all(), (p) => p.assetId);
    return this.db
      .select({ assetId: repositories.assetId, fullName: repositories.fullName })
      .from(repositories)
      .where(inArray(repositories.assetId, assetIds))
      .orderBy(asc(repositories.fullName))
      .all()
      .map((r) => {
        const run = this.db
          .select({ headSha: scanRuns.headSha })
          .from(scanRuns)
          .where(and(eq(scanRuns.assetId, r.assetId), eq(scanRuns.status, 'ingested'), notInArray(scanRuns.event, OTHER_EVENTS)))
          .orderBy(desc(scanRuns.id))
          .limit(1)
          .get();
        // Scanned without a single package: nothing to list, which is not the same as not knowing.
        return { assetId: r.assetId, name: r.fullName, url: `${this.config.githubUrl}/${r.fullName}`, commit: run?.headSha ?? null, packages: inventory.get(r.assetId) ?? (run ? [] : null) };
      });
  }
}

const download = (res: Response, name: string) =>
  res.setHeader('content-disposition', `attachment; filename="${name.replace(/[^\w.-]+/g, '-').replace(/^-+|-+$/g, '') || 'sbom'}.cdx.json"`);
