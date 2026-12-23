import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnApplicationShutdown } from '@nestjs/common';
import { and, inArray, isNotNull, like } from 'drizzle-orm';
import { z } from 'zod';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { findings, vulnerabilityIntel } from '../db/schema.js';
import { SerialQueue } from '../serial-queue.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const EPSS_BATCH = 100; // FIRST's API returns at most 100 records per page

const kevSchema = z.object({ vulnerabilities: z.array(z.object({ cveID: z.string() })) });
const epssSchema = z.object({ data: z.array(z.object({ cve: z.string(), epss: z.coerce.number(), percentile: z.coerce.number() })) });

/**
 * Keeps exploitability data for the CVEs in spar's findings: whether CISA lists them as exploited in the
 * wild (KEV), and FIRST's estimate of how likely exploitation is in the next 30 days (EPSS). Refreshed daily
 * and when new CVEs appear. Failures are logged and leave the last good data in place.
 */
@Injectable()
export class IntelService implements OnApplicationBootstrap, OnApplicationShutdown {
  private readonly log = new Logger(IntelService.name);
  private timer?: NodeJS.Timeout;
  private kev?: { ids: Set<string>; fetchedAt: number };
  private readonly queue = new SerialQueue();
  lastError: string | null = null;

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
  ) {}

  onApplicationBootstrap() {
    if (!this.config.vulnerabilityIntel || this.config.pollIntervalMs === 0) return;
    this.timer = setInterval(() => void this.refresh(), DAY_MS);
    this.timer.unref();
    void this.refresh();
  }

  onApplicationShutdown() {
    clearInterval(this.timer);
  }

  /** Refreshes data for every CVE in spar's findings, or only `ids`. Never throws; runs one at a time. */
  refresh(ids?: string[]): Promise<void> {
    return this.queue.run(() => this.doRefresh(ids));
  }

  private async doRefresh(only?: string[]): Promise<void> {
    const intel = this.config.vulnerabilityIntel;
    if (!intel) return;
    const ids =
      only?.filter((id) => id.startsWith('CVE-')) ??
      this.db
        .selectDistinct({ id: findings.vulnerabilityId })
        .from(findings)
        .where(and(isNotNull(findings.vulnerabilityId), like(findings.vulnerabilityId, 'CVE-%')))
        .all()
        .map((r) => r.id!);
    if (ids.length === 0) return;
    try {
      if (!this.kev || Date.now() - this.kev.fetchedAt > DAY_MS) {
        const kev = kevSchema.parse(await this.getJson(intel.kevUrl));
        this.kev = { ids: new Set(kev.vulnerabilities.map((v) => v.cveID)), fetchedAt: Date.now() };
      }
      const epss = new Map<string, { epss: number; percentile: number }>();
      for (let i = 0; i < ids.length; i += EPSS_BATCH) {
        const batch = ids.slice(i, i + EPSS_BATCH);
        const res = epssSchema.parse(await this.getJson(`${intel.epssUrl}?cve=${batch.join(',')}`));
        for (const d of res.data) epss.set(d.cve, d);
      }
      const updatedAt = new Date();
      this.db.transaction((tx) => {
        for (const id of ids) {
          const values = {
            epss: epss.get(id)?.epss ?? null,
            epssPercentile: epss.get(id)?.percentile ?? null,
            knownExploited: this.kev!.ids.has(id),
            updatedAt,
          };
          tx.insert(vulnerabilityIntel)
            .values({ id, ...values })
            .onConflictDoUpdate({ target: vulnerabilityIntel.id, set: values })
            .run();
        }
      });
      this.lastError = null;
    } catch (e) {
      this.lastError = (e as Error).message;
      this.log.warn(`Could not refresh exploitability data (KEV/EPSS): ${this.lastError}`);
    }
  }

  /** Exploitability data for the given CVEs, keyed by id. */
  lookup(ids: string[]) {
    if (ids.length === 0) return new Map<string, typeof vulnerabilityIntel.$inferSelect>();
    const rows = this.db.select().from(vulnerabilityIntel).where(inArray(vulnerabilityIntel.id, ids)).all();
    return new Map(rows.map((r) => [r.id, r]));
  }

  private async getJson(url: string): Promise<unknown> {
    const res = await fetch(url, { headers: { 'user-agent': 'spar' }, signal: AbortSignal.timeout(60_000) });
    if (!res.ok) throw new Error(`${new URL(url).host} answered ${res.status}`);
    return res.json();
  }
}
