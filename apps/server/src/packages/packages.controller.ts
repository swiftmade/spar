import { Controller, Get, Header, Inject, NotFoundException, Param, ParseIntPipe, Res } from '@nestjs/common';
import { and, asc, desc, eq, inArray, ne } from 'drizzle-orm';
import type { Response } from 'express';
import { osvEcosystem } from '../advisories/ecosystems.js';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { assets, packages, projects, repositories, scanRuns } from '../db/schema.js';
import { copyleftOf } from '../licenses/spdx.js';
import { IssuesService } from '../scans/issues.service.js';
import { buildSbom, type SbomRepository } from './sbom.js';

const SBOM_TYPE = 'application/vnd.cyclonedx+json; version=1.6';

/** What repositories are made of: each package with its version and license, and the same as an SBOM to hand over. */
@Controller('api')
export class PackagesController {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly issues: IssuesService,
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
      .map(({ id, type, target, name, version, direct, licenses }) => ({ id, type, target, name, version, direct, licenses, copyleft: copyleftOf(licenses ?? [], osvEcosystem(type)) }));
  }

  @Get('assets/:id/sbom')
  @Header('content-type', SBOM_TYPE)
  assetSbom(@Param('id', ParseIntPipe) id: number, @Res({ passthrough: true }) res: Response) {
    const [repository] = this.repositories([id]);
    if (!repository?.packages) throw new NotFoundException('spar has no package list for this yet. It comes with the first scan that finds a lockfile.');
    download(res, repository.name);
    return buildSbom({ name: repository.name, repository }, [repository]);
  }

  @Get('projects/:id/sbom')
  @Header('content-type', SBOM_TYPE)
  projectSbom(@Param('id', ParseIntPipe) id: number, @Res({ passthrough: true }) res: Response) {
    const project = this.db.select().from(projects).where(eq(projects.id, id)).get();
    if (!project) throw new NotFoundException();
    const found = this.repositories(this.issues.scopeOf(id));
    if (!found.some((r) => r.packages)) throw new NotFoundException('spar has no package lists for this project yet. They come with the first scans.');
    download(res, project.name);
    return buildSbom({ name: project.name }, found);
  }

  private repositories(assetIds: number[]): SbomRepository[] {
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
          .where(and(eq(scanRuns.assetId, r.assetId), eq(scanRuns.status, 'ingested'), ne(scanRuns.event, 'pull_request')))
          .orderBy(desc(scanRuns.id))
          .limit(1)
          .get();
        // Scanned without a single package: nothing to list, which is not the same as not knowing.
        return { name: r.fullName, url: `${this.config.githubUrl}/${r.fullName}`, commit: run?.headSha ?? null, packages: inventory.get(r.assetId) ?? (run ? [] : null) };
      });
  }
}

const download = (res: Response, name: string) =>
  res.setHeader('content-disposition', `attachment; filename="${name.replace(/[^\w.-]+/g, '-').replace(/^-+|-+$/g, '') || 'sbom'}.cdx.json"`);
