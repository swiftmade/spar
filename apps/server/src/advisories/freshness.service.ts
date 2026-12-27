import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnApplicationShutdown } from '@nestjs/common';
import { eq, max } from 'drizzle-orm';
import { AlertsService } from '../alerts/alerts.service.js';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { packages, settings } from '../db/schema.js';
import { FindingsStore } from '../scans/findings-store.js';
import { IntelService } from '../scans/intel.service.js';
import { SerialQueue } from '../serial-queue.js';
import { OsvService } from './osv.service.js';

const HOUR_MS = 60 * 60 * 1000;
const LAST_RUN = 'daily_match_at';

/**
 * The daily look at what changed in the world rather than in the code: every stored package inventory is
 * matched against OSV again, and CISA's list of exploited vulnerabilities is refreshed. This is how a new
 * advisory reaches a repository that nobody pushed to. Runs once a day, checked hourly; a restart does
 * not run it again early.
 */
@Injectable()
export class FreshnessService implements OnApplicationBootstrap, OnApplicationShutdown {
  private readonly log = new Logger(FreshnessService.name);
  private readonly queue = new SerialQueue();
  private timer?: NodeJS.Timeout;

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly osv: OsvService,
    private readonly intel: IntelService,
    private readonly store: FindingsStore,
    private readonly alerts: AlertsService,
  ) {}

  onApplicationBootstrap() {
    if (!this.config.vulnerabilityIntel || this.config.pollIntervalMs === 0) return;
    const tick = () => {
      const last = Number(this.db.select().from(settings).where(eq(settings.key, LAST_RUN)).get()?.value ?? 0);
      if (Date.now() - last >= 24 * HOUR_MS) void this.run().catch((e) => this.log.warn(`Daily matching failed: ${(e as Error).message}`));
    };
    this.timer = setInterval(tick, HOUR_MS);
    this.timer.unref();
    tick();
  }

  onApplicationShutdown() {
    clearInterval(this.timer);
  }

  run(): Promise<void> {
    return this.queue.coalesce('daily', () => this.doRun());
  }

  private async doRun(): Promise<void> {
    const startedAt = Date.now();
    await this.intel.refresh();
    let failed = 0;
    for (const assetId of this.osv.assetsWithInventory()) {
      try {
        const matched = this.newestPackage(assetId);
        const results = await this.osv.rematch(assetId);
        if (this.newestPackage(assetId) !== matched) continue; // a scan replaced the packages meanwhile, and matched its own
        if (results) await this.alerts.afterApply(assetId, this.store.apply(assetId, results, new Date(), null, { rematch: true }), { deliver: false });
      } catch (e) {
        failed++;
        this.osv.fail(e);
      }
    }
    await this.alerts.evaluate(); // findings CISA newly lists as exploited on any asset; then one message for the run
    const value = String(startedAt);
    this.db.insert(settings).values({ key: LAST_RUN, value }).onConflictDoUpdate({ target: settings.key, set: { value } }).run();
    if (failed) this.log.warn(`Daily matching: ${failed} assets could not be matched; their findings were left as they were.`);
  }

  /** Tells one inventory of an asset from the next: a scan replaces all its rows, and their ids are never reused. */
  private newestPackage(assetId: number): number | null {
    return this.db.select({ id: max(packages.id) }).from(packages).where(eq(packages.assetId, assetId)).get()?.id ?? null;
  }
}
