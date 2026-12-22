import { Body, Controller, Delete, HttpCode, Inject, NotFoundException, Param, ParseIntPipe, Post, Res } from '@nestjs/common';
import type { Response } from 'express';
import { eq } from 'drizzle-orm';
import { z } from 'zod';
import { Public } from '../auth/session.guard.js';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { assets, hosts, projects } from '../db/schema.js';
import { parseBody } from '../validation.js';
import { HostsService } from './hosts.service.js';
import { agentReportSchema } from './report-schema.js';

const addBody = z.object({ name: z.string().trim().min(1).max(120), projectId: z.number().int().positive().optional() });

@Controller('api/hosts')
export class HostsController {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly hosts: HostsService,
  ) {}

  /** Adds a host. The reply carries its agent key, which spar cannot show again. */
  @Post()
  add(@Body() body: unknown) {
    const input = parseBody(addBody, body);
    if (input.projectId && !this.db.select().from(projects).where(eq(projects.id, input.projectId)).get()) {
      throw new NotFoundException('No such project.');
    }
    const { id, key } = this.hosts.add(input.name, input.projectId);
    return { id, key, server: this.config.url };
  }

  /** A new key, for a host being reinstalled or a key that leaked. The old one stops working. */
  @Post(':id/key')
  rotate(@Param('id', ParseIntPipe) id: number) {
    this.mustExist(id);
    return { key: this.hosts.rotateKey(id), server: this.config.url };
  }

  /** Removes the host and everything found on it. Its agent's reports are refused from then on. */
  @Delete(':id')
  remove(@Param('id', ParseIntPipe) id: number) {
    this.mustExist(id);
    this.db.delete(assets).where(eq(assets.id, id)).run();
  }

  private mustExist(id: number) {
    if (!this.db.select().from(hosts).where(eq(hosts.assetId, id)).get()) throw new NotFoundException();
  }
}

/** Where agents send their reports. Authenticated by the host's key, not by a session. */
@Controller('api/agent')
export class AgentController {
  constructor(private readonly hosts: HostsService) {}

  /** The key was checked before the body was read (bootstrap.ts), which leaves the host's id here. */
  @Public()
  @Post('report')
  @HttpCode(202)
  async report(@Res({ passthrough: true }) res: Response, @Body() body: unknown) {
    await this.hosts.ingest(res.locals.hostId as number, parseBody(agentReportSchema, body));
  }
}
