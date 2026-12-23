import { Body, ConflictException, Controller, Delete, Get, Header, HttpCode, NotFoundException, Param, ParseIntPipe, Post, Inject, StreamableFile } from '@nestjs/common';
import { eq } from 'drizzle-orm';
import { z } from 'zod';
import { DB, type Db } from '../db/db.module.js';
import { assets, domainIcons, domains, projects } from '../db/schema.js';
import { parseBody } from '../validation.js';
import { DomainsService } from './domains.service.js';

/** Accepts a bare hostname or a pasted URL, and keeps only the hostname. */
const hostname = z
  .string()
  .trim()
  .toLowerCase()
  .transform((v) => v.replace(/^[a-z]+:\/\//, '').replace(/[/?#:].*$/, '').replace(/\.$/, ''))
  .pipe(
    z
      .string()
      .max(253)
      .regex(/^(?=.*[a-z])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/, 'Enter a domain name, like app.example.com'),
  );
const addBody = z.object({ hostname, projectId: z.number().int().positive().optional() });

@Controller('api/domains')
export class DomainsController {
  constructor(
    @Inject(DB) private readonly db: Db,
    private readonly domains: DomainsService,
  ) {}

  /**
   * The site's favicon. It comes from outside and may be an SVG, which can hold scripts: harmless in an <img>,
   * and the policy keeps it harmless when someone opens the address itself.
   */
  @Get(':id/icon')
  @Header('content-security-policy', "default-src 'none'; style-src 'unsafe-inline'; sandbox")
  @Header('x-content-type-options', 'nosniff')
  @Header('cache-control', 'private, max-age=31536000, immutable')
  icon(@Param('id', ParseIntPipe) id: number) {
    const icon = this.db.select().from(domainIcons).where(eq(domainIcons.assetId, id)).get();
    if (!icon) throw new NotFoundException();
    return new StreamableFile(icon.data, { type: icon.contentType });
  }

  /** Adds a domain, optionally straight into a project. It is checked once its TXT record is verified. */
  @Post()
  add(@Body() body: unknown) {
    const input = parseBody(addBody, body);
    if (input.projectId && !this.db.select().from(projects).where(eq(projects.id, input.projectId)).get()) {
      throw new NotFoundException('No such project.');
    }
    const id = this.domains.add(input.hostname, input.projectId);
    if (id === null) throw new ConflictException(`${input.hostname} is already added.`);
    return { id };
  }

  @Post(':id/verify')
  @HttpCode(200)
  async verify(@Param('id', ParseIntPipe) id: number) {
    if (!this.db.select().from(domains).where(eq(domains.assetId, id)).get()) throw new NotFoundException();
    return this.domains.verify(id);
  }

  /** Removes the domain and everything found on it. */
  @Delete(':id')
  remove(@Param('id', ParseIntPipe) id: number) {
    if (!this.db.select().from(domains).where(eq(domains.assetId, id)).get()) throw new NotFoundException();
    this.db.delete(assets).where(eq(assets.id, id)).run();
  }
}
