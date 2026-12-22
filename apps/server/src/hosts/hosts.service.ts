import { createHash, randomBytes } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { eq } from 'drizzle-orm';
import { DB, type Db } from '../db/db.module.js';
import { assetProjects, assets, hosts, type MaintenanceWindow } from '../db/schema.js';
import { CONFIG, type Config } from '../config.js';
import { FindingsStore } from '../scans/findings-store.js';
import { AlertsService } from '../alerts/alerts.service.js';
import { SerialQueue } from '../serial-queue.js';
import { EolService } from './eol.service.js';
import type { AgentReport } from './report-schema.js';
import { evaluate, productsFor } from './rules.js';

export interface AgentReply {
  /** The window in the team's time zone; null when none is set. */
  maintenance: (MaintenanceWindow & { timeZone: string }) | null;
}

export const hashKey = (key: string) => createHash('sha256').update(key).digest('hex');
const newKey = () => `spar_agent_${randomBytes(32).toString('base64url')}`;

/** Servers that report through spar-agent: enrollment keys, and turning each report into findings. */
@Injectable()
export class HostsService {
  /** One queue per host: a host's reports apply in order, and hosts do not wait for each other. */
  private readonly queues = new Map<number, SerialQueue>();

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly store: FindingsStore,
    private readonly eol: EolService,
    private readonly alerts: AlertsService,
  ) {}

  /** Adds a host and returns its key; only the key's hash is stored, so this is the one time it is seen. */
  add(name: string, projectId?: number): { id: number; key: string } {
    const key = newKey();
    const id = this.db.transaction((tx) => {
      const asset = tx.insert(assets).values({ type: 'host', name }).returning({ id: assets.id }).get();
      tx.insert(hosts).values({ assetId: asset.id, keyHash: hashKey(key) }).run();
      if (projectId) tx.insert(assetProjects).values({ assetId: asset.id, projectId }).run();
      return asset.id;
    });
    return { id, key };
  }

  /** Replaces the key: the old one stops working at once. */
  rotateKey(assetId: number): string {
    const key = newKey();
    this.db.update(hosts).set({ keyHash: hashKey(key) }).where(eq(hosts.assetId, assetId)).run();
    return key;
  }

  /** The host an `Authorization: Bearer spar_agent_…` header belongs to, if any. */
  hostForAuthorization(header: string | undefined): number | null {
    const key = /^Bearer (spar_agent_[A-Za-z0-9_-]{20,100})$/.exec(header ?? '')?.[1];
    if (!key) return null;
    return this.db.select({ id: hosts.assetId }).from(hosts).where(eq(hosts.keyHash, hashKey(key))).get()?.id ?? null;
  }

  /** Applies a report; returns the maintenance window to send back, which the agent installs if it may. */
  ingest(assetId: number, report: AgentReport): Promise<AgentReply> {
    let queue = this.queues.get(assetId);
    if (!queue) this.queues.set(assetId, (queue = new SerialQueue()));
    return queue.run(async () => {
      const before = this.db.select({ facts: hosts.facts }).from(hosts).where(eq(hosts.assetId, assetId)).get();
      const eol = await this.eol.lookup(productsFor(report));
      const results = evaluate(report, eol);
      const at = new Date();
      const applied = this.store.apply(assetId, results, at, null);
      void this.alerts.afterApply(assetId, applied).catch(() => undefined); // logged by AlertsService
      const { packages, ...facts } = report;
      this.db
        .update(hosts)
        .set({
          lastReportAt: at,
          agentVersion: report.agentVersion,
          facts: { ...facts, packages: packages ? { scanner: packages.scanner, version: packages.version, vulnerable: packages.vulns.length } : null },
        })
        .where(eq(hosts.assetId, assetId))
        .run();
      this.announceReboot(assetId, before?.facts as Partial<AgentReport> | null, report);
      return { maintenance: this.windowFor(assetId) };
    });
  }

  /** The window as the agent gets it: in the team's time zone. */
  windowFor(assetId: number): AgentReply['maintenance'] {
    const w = this.db.select({ maintenance: hosts.maintenance }).from(hosts).where(eq(hosts.assetId, assetId)).get()?.maintenance;
    return w ? { ...w, timeZone: this.config.timeZone } : null;
  }

  /** One line to the alert webhook per maintenance reboot that worked; failures become findings instead. */
  private announceReboot(assetId: number, previous: Partial<AgentReport> | null, report: AgentReport) {
    const last = report.maintenance?.lastReboot;
    if (!last?.rebooted || !last.ok || previous?.maintenance?.lastReboot?.at === last.at) return;
    const name = this.db.select({ name: assets.name }).from(assets).where(eq(assets.id, assetId)).get()?.name ?? report.host.hostname;
    const kernel = last.expectedKernel && last.kernelBefore !== last.kernelAfter ? ` (kernel ${last.kernelBefore} → ${last.kernelAfter})` : '';
    void this.alerts.notify(`${name} rebooted in its maintenance window to apply updates${kernel}.`);
  }
}
