import { Body, Controller, Delete, Get, Headers, HttpCode, Inject, NotFoundException, Param, ParseIntPipe, Post, Put, Res, UnauthorizedException } from '@nestjs/common';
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

const windowBody = z.object({
  days: z.array(z.number().int().min(0).max(6)).min(1).max(7).transform((d) => [...new Set(d)].sort()),
  start: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/, 'Start as HH:MM, e.g. 03:00'),
  durationMinutes: z.number().int().min(30).max(360),
});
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

  /**
   * Sets when the agent may reboot this host for a pending kernel update. The agent gets it with the reply to
   * its next report, and acts only if the host's own config allows reboots.
   */
  @Put(':id/maintenance')
  setMaintenance(@Param('id', ParseIntPipe) id: number, @Body() body: unknown) {
    this.mustExist(id);
    const window = parseBody(windowBody, body);
    this.db.update(hosts).set({ maintenance: window }).where(eq(hosts.assetId, id)).run();
    return { ...window, timeZone: this.config.timeZone };
  }

  @Delete(':id/maintenance')
  clearMaintenance(@Param('id', ParseIntPipe) id: number) {
    this.mustExist(id);
    this.db.update(hosts).set({ maintenance: null }).where(eq(hosts.assetId, id)).run();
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

  /**
   * The current maintenance window, which the agent asks for right before it reboots: turning the window off
   * in spar takes effect then, not only at the next daily report.
   */
  @Public()
  @Get('maintenance')
  maintenance(@Headers('authorization') authorization: string | undefined) {
    const id = this.hosts.hostForAuthorization(authorization);
    if (id === null) throw new UnauthorizedException('Unknown agent key.');
    return { maintenance: this.hosts.windowFor(id) };
  }

  /** The key was checked before the body was read (bootstrap.ts), which leaves the host's id here. */
  @Public()
  @Post('report')
  @HttpCode(202)
  report(@Res({ passthrough: true }) res: Response, @Body() body: unknown) {
    return this.hosts.ingest(res.locals.hostId as number, parseBody(agentReportSchema, body));
  }
}
