import { Inject, Injectable, Logger } from '@nestjs/common';
import { and, eq, gt, inArray, isNull, or } from 'drizzle-orm';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { alerts, assetProjects, assets, findings, projects, vulnerabilityIntel } from '../db/schema.js';
import type { Applied } from '../scans/findings-store.js';
import { describeIssue } from '../scans/grouping.js';
import { IntelService } from '../scans/intel.service.js';
import { autoReason } from '../scans/auto-ignore.js';
import { IgnoreRulesService } from '../scans/ignore-rules.js';
import { SerialQueue } from '../serial-queue.js';
import { SettingsService } from '../settings/settings.service.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_LINES = 15;

type Reason = (typeof alerts.$inferSelect)['reason'];

/**
 * Tells the team about news only. A finding alerts once per reason: when it is critical, and when it is
 * exploited in the wild (CISA KEV), including when KEV adds it later. It does not alert when it is part of
 * an asset's baseline (see FindingsStore.apply), when it was there before alerts existed (migration 0008), or
 * when its issue is ignored. One message per run, grouped by issue; alerts that could not be delivered are
 * retried for a day and then dropped, so a webhook set up later does not flush old news.
 */
@Injectable()
export class AlertsService {
  private readonly log = new Logger(AlertsService.name);
  private readonly queue = new SerialQueue();
  lastError: string | null = null;

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly intel: IntelService,
    private readonly settings: SettingsService,
    private readonly ignores: IgnoreRulesService,
  ) {}

  /**
   * After findings changed: exploitability data for new CVEs first, so "exploited" is known, then alerts.
   * `deliver: false` only records them, for a caller that sends one message for many assets at the end.
   */
  async afterApply(assetId: number, applied: Applied, { deliver = true } = {}): Promise<void> {
    if (applied.newCves.length) await this.intel.refresh(applied.newCves);
    await this.evaluate(assetId, applied.baseline, { deliver });
  }

  /** Records what is news and sends it. Without an asset, looks at every asset (after KEV changed). */
  evaluate(assetId?: number, baseline: string[] = [], { deliver = true } = {}): Promise<void> {
    return this.queue.run(() => this.doEvaluate(assetId, baseline, deliver));
  }

  private async doEvaluate(assetId: number | undefined, baseline: string[], deliver: boolean): Promise<void> {
    const now = new Date();
    this.ignores.sweep(now); // what a rule ignored may just have become exploited
    const notable = this.db
      .select({
        assetId: findings.assetId,
        fingerprint: findings.fingerprint,
        severity: findings.severity,
        kind: findings.kind,
        file: findings.file,
        vulnerabilityId: findings.vulnerabilityId,
        details: findings.details,
        exploited: vulnerabilityIntel.knownExploited,
      })
      .from(findings)
      .leftJoin(vulnerabilityIntel, eq(vulnerabilityIntel.id, findings.vulnerabilityId))
      .where(
        and(
          eq(findings.status, 'open'),
          assetId === undefined ? undefined : eq(findings.assetId, assetId),
          or(eq(findings.severity, 'critical'), eq(vulnerabilityIntel.knownExploited, true)),
        ),
      )
      .all();
    const recorded = new Set(
      this.db
        .select({ assetId: alerts.assetId, fingerprint: alerts.fingerprint, reason: alerts.reason })
        .from(alerts)
        .where(assetId === undefined ? undefined : eq(alerts.assetId, assetId))
        .all()
        .map((a) => `${a.assetId}\0${a.fingerprint}\0${a.reason}`),
    );
    const isBaseline = new Set(baseline);
    const rows: Array<typeof alerts.$inferInsert> = [];
    for (const f of notable) {
      const reasons: Reason[] = [];
      if (f.severity === 'critical' && !autoReason(f, { host: false, knownExploited: !!f.exploited, epss: null })) reasons.push('critical');
      if (f.exploited) reasons.push('exploited');
      for (const reason of reasons) {
        if (recorded.has(`${f.assetId}\0${f.fingerprint}\0${reason}`)) continue;
        rows.push({ assetId: f.assetId, fingerprint: f.fingerprint, reason, createdAt: now, baseline: assetId === f.assetId && isBaseline.has(f.fingerprint) });
      }
    }
    for (let i = 0; i < rows.length; i += 500) this.db.insert(alerts).values(rows.slice(i, i + 500)).onConflictDoNothing().run();
    if (deliver) await this.deliver(now);
  }

  /** Sends pending alerts younger than a day, in one message. */
  private async deliver(now: Date): Promise<void> {
    const url = this.settings.alertWebhook();
    if (!url) return;
    const pending = this.db
      .select()
      .from(alerts)
      .where(and(isNull(alerts.sentAt), eq(alerts.baseline, false), gt(alerts.createdAt, new Date(now.getTime() - DAY_MS))))
      .all();
    if (pending.length === 0) return;
    const text = this.compose(pending);
    if (!text) return;
    try {
      await this.post(url, text);
      this.lastError = null;
    } catch (e) {
      this.lastError = (e as Error).message;
      this.log.warn(`Sending alerts failed (retried on the next run for up to a day): ${this.lastError}`);
      return;
    }
    for (const a of pending) {
      this.db
        .update(alerts)
        .set({ sentAt: now })
        .where(and(eq(alerts.assetId, a.assetId), eq(alerts.fingerprint, a.fingerprint), eq(alerts.reason, a.reason)))
        .run();
    }
  }

  /** One line per issue: what it is, why it alerts, where it is, and a link. Null if nothing is still open. */
  private compose(pending: Array<typeof alerts.$inferSelect>): string | null {
    const assetIds = [...new Set(pending.map((a) => a.assetId))];
    const open = this.db
      .select()
      .from(findings)
      .where(and(inArray(findings.assetId, assetIds), eq(findings.status, 'open')))
      .all();
    const byFingerprint = new Map(open.map((f) => [`${f.assetId}\0${f.fingerprint}`, f]));
    const names = new Map(this.db.select({ id: assets.id, name: assets.name }).from(assets).where(inArray(assets.id, assetIds)).all().map((a) => [a.id, a.name]));
    const projectNames = Map.groupBy(
      this.db
        .select({ assetId: assetProjects.assetId, name: projects.name })
        .from(assetProjects)
        .innerJoin(projects, eq(projects.id, assetProjects.projectId))
        .where(inArray(assetProjects.assetId, assetIds))
        .all(),
      (p) => p.assetId,
    );
    const issues = new Map<string, { assetId: number; issueKey: string; reasons: Set<Reason> }>();
    for (const a of pending) {
      const f = byFingerprint.get(`${a.assetId}\0${a.fingerprint}`);
      if (!f) continue; // fixed or ignored since
      const key = `${a.assetId}\0${f.issueKey}`;
      const issue = issues.get(key) ?? { assetId: a.assetId, issueKey: f.issueKey, reasons: new Set<Reason>() };
      issue.reasons.add(a.reason);
      issues.set(key, issue);
    }
    if (issues.size === 0) return null;
    const lines = [...issues.values()]
      .sort((a, b) => Number(b.reasons.has('exploited')) - Number(a.reasons.has('exploited')))
      .map((i) => {
        const { title } = describeIssue(open.filter((f) => f.assetId === i.assetId && f.issueKey === i.issueKey));
        const why = [i.reasons.has('exploited') && 'exploited in the wild', i.reasons.has('critical') && 'critical'].filter(Boolean).join(', ');
        const where = [names.get(i.assetId), ...(projectNames.get(i.assetId) ?? []).map((p) => p.name)].join(' · ');
        return `• *${why}* — ${title} — ${where} — <${this.config.url}/#/assets/${i.assetId}|open in spar>`;
      });
    const head = `*spar: ${lines.length === 1 ? 'a new issue needs' : `${lines.length} new issues need`} attention*`;
    const shown = lines.slice(0, MAX_LINES);
    if (lines.length > MAX_LINES) shown.push(`…and ${lines.length - MAX_LINES} more in <${this.config.url}|spar>`);
    return [head, ...shown].join('\n');
  }

  /** A one-off message (a maintenance reboot), if a webhook is set. Failures are logged, not retried. */
  async notify(text: string): Promise<void> {
    const url = this.settings.alertWebhook();
    if (!url) return;
    await this.post(url, text).catch((e: Error) => this.log.warn(`Sending a notice failed: ${e.message}`));
  }

  /** Sends a message to the webhook: Slack's format, which Mattermost and Rocket.Chat accept too. */
  async post(url: string, text: string): Promise<void> {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) throw new Error(`the webhook answered ${res.status} ${res.statusText}`);
  }
}
