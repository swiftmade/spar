import { Controller, Get, HttpCode, Inject, Param, ParseIntPipe, Post, Query } from '@nestjs/common';
import { and, eq, inArray } from 'drizzle-orm';
import { z } from 'zod';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { packages, repositories } from '../db/schema.js';
import { parseBody } from '../validation.js';
import { ExplainService } from './explain.service.js';

const usageQuery = z.object({ package: z.string().min(1).max(500), version: z.string().max(200).default(''), file: z.string().max(1000).default('') });

/** What the issue panel adds to an issue: what it means, and where the package is used. */
@Controller('api')
export class ExplainController {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly explain: ExplainService,
  ) {}

  /** POST: the first time a vulnerability is opened, this writes its explanation, which costs a Claude call. */
  @Post('findings/:id/explain')
  @HttpCode(200)
  explanation(@Param('id', ParseIntPipe) id: number) {
    return this.explain.ofFinding(id);
  }

  /** How a package gets into a repository, and the lines that import it or what brings it in. Null: not known. */
  @Get('assets/:id/usage')
  usage(@Param('id', ParseIntPipe) id: number, @Query() query: unknown) {
    const q = parseBody(usageQuery, query);
    const rows = this.db.select().from(packages).where(and(eq(packages.assetId, id), eq(packages.name, q.package))).all();
    const pkg = rows.find((p) => p.version === q.version && p.target === q.file) ?? rows.find((p) => p.version === q.version) ?? rows[0];
    if (!pkg) return null;
    const via = pkg.via ?? [];
    const names = [...new Set([pkg.name, ...via.map((path) => path[0].name)])];
    const used = this.db.select({ name: packages.name, usedIn: packages.usedIn }).from(packages).where(and(eq(packages.assetId, id), eq(packages.type, pkg.type), inArray(packages.name, names))).all();
    const repo = this.db.select({ fullName: repositories.fullName, branch: repositories.defaultBranch }).from(repositories).where(eq(repositories.assetId, id)).get();
    return {
      source: repo ? `${this.config.githubUrl}/${repo.fullName}/blob/${repo.branch}` : null,
      direct: pkg.direct,
      dev: pkg.dev,
      /** From a package the repository asks for down to this one. */
      via,
      /** By package name. A package missing here: its language is not looked at, or the scan predates this. */
      usedIn: Object.fromEntries(used.flatMap((u) => (u.usedIn ? [[u.name, u.usedIn]] : []))),
    };
  }
}
