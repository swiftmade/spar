import { Inject, Injectable } from '@nestjs/common';
import { eq, inArray } from 'drizzle-orm';
import { DB, type Db } from '../db/db.module.js';
import { findings } from '../db/schema.js';
import type { ScanResults } from './results.js';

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
   * reports are marked fixed. Ignored findings stay ignored. Returns CVE ids seen for the first time.
   */
  apply(assetId: number, results: ScanResults, at: Date, runId: number | null): string[] {
    return this.db.transaction((tx) => {
      const existing = new Map(
        tx
          .select({
            id: findings.id,
            fingerprint: findings.fingerprint,
            status: findings.status,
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
          tx.insert(findings)
            .values({ ...f, assetId, status: 'open', firstSeenRunId: runId, firstSeenAt: at, lastSeenRunId: runId, lastSeenAt: at })
            .run();
          if (f.vulnerabilityId) newCves.add(f.vulnerabilityId);
          continue;
        }
        const same =
          known.status !== 'fixed' &&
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
          tx.update(findings)
            .set({
              ...content,
              lastSeenRunId: runId,
              lastSeenAt: at,
              ...(known.status === 'fixed' ? { status: 'open' as const, fixedAt: null } : {}),
            })
            .where(eq(findings.id, known.id))
            .run();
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
          tx.update(findings).set({ status: 'fixed', fixedAt: at }).where(eq(findings.id, f.id)).run();
        }
      }
      return [...newCves];
    });
  }
}
