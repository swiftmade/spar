import { Inject, Injectable } from '@nestjs/common';
import { and, eq, inArray, sql } from 'drizzle-orm';
import { DB, type Db } from '../db/db.module.js';
import { alerts, assetSources, findings, packages } from '../db/schema.js';
import { ignoredBy, ruleFinder } from './ignore-rules.js';
import type { ScanResults } from './results.js';

/** A finding alerts at most once per reason in this time, however often it is fixed and comes back. */
export const ALERT_PAUSE_MS = 24 * 60 * 60 * 1000;

/**
 * Applies one complete look at an asset (a repository scan, a domain check) to its findings. Shared by every
 * kind of asset, so findings behave the same everywhere.
 */
@Injectable()
export class FindingsStore {
  constructor(@Inject(DB) private readonly db: Db) {}

  /**
   * Updates an asset's findings from one complete look at it, in one transaction: new findings open, known
   * ones are refreshed (and reopened if they had been fixed), and open findings a completed tool no longer
   * reports are marked fixed. Ignored findings stay ignored, except that "not affected" is
   * a claim about one version: when the package's version changes, the finding opens again. What an
   * ignore rule covers is ignored from the start. A package inventory, if the results carry one,
   * replaces the asset's.
   *
   * "Marked fixed" is a claim this look settles: gone confirms it, still there reopens the finding. Only a look
   * from after the claim can: not an older scan arriving late, nor `rematch`, the same packages held against newer advisories.
   *
   * New findings are baseline when their source (tool, check, agent area) has never completed on this asset
   * before: a first scan, or a newly added check, describes the asset as it is, and is not news to alert on.
   * A finding this look reopens is news again: its alerts become unsent, and wait until ALERT_PAUSE_MS after they last went out.
   */
  apply(assetId: number, results: ScanResults, at: Date, runId: number | null, { rematch = false } = {}): Applied {
    return this.db.transaction((tx) => {
      const completedBefore = new Set(tx.select({ source: assetSources.source }).from(assetSources).where(eq(assetSources.assetId, assetId)).all().map((s) => s.source));
      const baseline: string[] = [];
      const existing = new Map(
        tx
          .select({
            id: findings.id,
            fingerprint: findings.fingerprint,
            status: findings.status,
            justification: findings.justification,
            markedFixedAt: findings.markedFixedAt,
            tool: findings.tool,
            issueKey: findings.issueKey,
            title: findings.title,
            severity: findings.severity,
            file: findings.file,
            line: findings.line,
            details: findings.details,
          })
          .from(findings)
          .where(eq(findings.assetId, assetId))
          .all()
          .map((f) => [f.fingerprint, f]),
      );
      const canSettle = (f: { markedFixedAt: Date | null }) => !f.markedFixedAt || (!rematch && at > f.markedFixedAt);
      const ruleFor = ruleFinder(tx, assetId);
      const newCves = new Set<string>();
      const unchanged: number[] = [];
      for (const f of results.findings) {
        const known = existing.get(f.fingerprint);
        // issueKey included: an upgraded package that is still vulnerable moves to the issue of its new version.
        // tool included: one finding can come from another collector over time (a port Docker now publishes).
        const content = {
          tool: f.tool,
          issueKey: f.issueKey,
          title: f.title,
          severity: f.severity,
          file: f.file,
          line: f.line,
          details: f.details,
          vulnerabilityId: f.vulnerabilityId,
        };
        if (!known) {
          const rule = ruleFor(f);
          tx.insert(findings)
            .values({ ...f, assetId, status: 'open', firstSeenRunId: runId, firstSeenAt: at, lastSeenRunId: runId, lastSeenAt: at, ...(rule && ignoredBy(rule)) })
            .run();
          if (f.vulnerabilityId) newCves.add(f.vulnerabilityId);
          if (!completedBefore.has(f.tool)) baseline.push(f.fingerprint);
          continue;
        }
        const same =
          (known.status !== 'fixed' || !canSettle(known)) &&
          known.tool === content.tool &&
          known.issueKey === content.issueKey &&
          known.title === content.title &&
          known.severity === content.severity &&
          known.file === content.file &&
          known.line === content.line &&
          JSON.stringify(known.details) === JSON.stringify(content.details);
        if (same) {
          unchanged.push(known.id); // only "last seen" moves: batched below
        } else {
          const back = known.status === 'fixed' && canSettle(known);
          const rule = back && ruleFor(f);
          tx.update(findings)
            .set({
              ...content,
              lastSeenRunId: runId,
              lastSeenAt: at,
              ...(back ? { status: 'open' as const, fixedAt: null, reopenedAt: at, ...(rule && ignoredBy(rule)) } : {}),
              ...(known.status === 'ignored' && known.justification && known.details.installedVersion !== f.details.installedVersion ? { status: 'open' as const, ignoredAt: null } : {}),
            })
            .where(eq(findings.id, known.id))
            .run();
          // Its return is news. Noted here, not by comparing times later: a scan can be older than the alert it follows.
          if (back && !rule) {
            const now = new Date();
            tx.update(alerts)
              .set({
                createdAt: sql`max(${Math.floor(now.getTime() / 1000)}, coalesce(${alerts.sentAt} + ${ALERT_PAUSE_MS / 1000}, ${alerts.createdAt}))`,
                sentAt: null,
                baseline: false,
                returnedAt: now,
              })
              .where(and(eq(alerts.assetId, assetId), eq(alerts.fingerprint, f.fingerprint)))
              .run();
          }
        }
      }
      for (let i = 0; i < unchanged.length; i += 500) {
        tx.update(findings)
          .set({ lastSeenRunId: runId, lastSeenAt: at })
          .where(inArray(findings.id, unchanged.slice(i, i + 500)))
          .run();
      }
      const seen = new Set(results.findings.map((f) => f.fingerprint));
      const completed = new Set<string>(results.completed);
      for (const f of existing.values()) {
        if (f.status === 'open' && completed.has(f.tool) && !seen.has(f.fingerprint)) {
          tx.update(findings).set({ status: 'fixed', fixedAt: at, markedFixedAt: null, fixedNote: null, reopenedAt: null }).where(eq(findings.id, f.id)).run();
        }
        if (f.status === 'fixed' && f.markedFixedAt && canSettle(f) && completed.has(f.tool) && !seen.has(f.fingerprint)) {
          tx.update(findings).set({ markedFixedAt: null }).where(eq(findings.id, f.id)).run();
        }
      }
      const firstRuns = results.completed.filter((s) => !completedBefore.has(s));
      if (firstRuns.length) tx.insert(assetSources).values(firstRuns.map((source) => ({ assetId, source, firstCompletedAt: at }))).run();
      if (results.inventory) {
        tx.delete(packages).where(eq(packages.assetId, assetId)).run();
        for (let i = 0; i < results.inventory.length; i += 500) {
          tx.insert(packages).values(results.inventory.slice(i, i + 500).map((p) => ({ assetId, ...p }))).run();
        }
      }
      return { newCves: [...newCves], baseline };
    });
  }
}

export interface Applied {
  /** CVE ids seen for the first time, to fetch exploitability data for. */
  newCves: string[];
  /** Fingerprints of new findings that are the asset's baseline rather than news (see apply). */
  baseline: string[];
}
