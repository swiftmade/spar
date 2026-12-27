import { Inject, Injectable } from '@nestjs/common';
import { eq, inArray } from 'drizzle-orm';
import { DB, type Db } from '../db/db.module.js';
import { assets, assetSources, findings, packages } from '../db/schema.js';
import { seenOutsideTests } from './auto-ignore.js';
import { ignoredBy, ruleFinder } from './ignore-rules.js';
import { HISTORY_TOOL, type NormalizedFinding, type ScanResults } from './results.js';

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
   * replaces the asset's. Whether git history could be searched is kept on the asset, for its page to say.
   *
   * A leaked secret that is gone from the code still works until someone rotates it, which no scan can see. So it
   * stays open, with `goneAt`, until a person marks it fixed. One that is only in git history is the same from the
   * start. It stays in history when it is rotated, so seeing it there never undoes what a person decided. It does
   * reopen, once, what earlier versions of spar closed by themselves.
   *
   * "Marked fixed" is a claim this look settles: gone confirms it, still there reopens the finding. Only a look
   * from after the claim can: not an older scan arriving late, nor `rematch`, the same packages held against newer advisories.
   * Nothing confirms it for a secret, so that stays a claim, which can be taken back at any time.
   *
   * New findings are baseline when their source (tool, check, agent area) has never completed on this asset
   * before: a first scan, or a newly added check, describes the asset as it is, and is not news to alert on.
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
            kind: findings.kind,
            status: findings.status,
            justification: findings.justification,
            markedFixedAt: findings.markedFixedAt,
            fixedNote: findings.fixedNote,
            tool: findings.tool,
            issueKey: findings.issueKey,
            title: findings.title,
            severity: findings.severity,
            file: findings.file,
            line: findings.line,
            details: findings.details,
            goneAt: findings.goneAt,
            seenOutsideTests: findings.seenOutsideTests,
          })
          .from(findings)
          .where(eq(findings.assetId, assetId))
          .all()
          .map((f) => [f.fingerprint, f]),
      );
      const canSettle = (f: { markedFixedAt: Date | null }) => !f.markedFixedAt || (!rematch && at > f.markedFixedAt);
      const ruleFor = ruleFinder(tx, assetId);
      const newCves = new Set<string>();
      const outside = new Set([...existing.values(), ...results.findings, ...(results.history ?? [])].filter(seenOutsideTests).map((f) => f.fingerprint));
      const add = (f: NormalizedFinding, goneAt: Date | null = null) => {
        const rule = ruleFor(f);
        tx.insert(findings)
          .values({ ...f, assetId, goneAt, seenOutsideTests: outside.has(f.fingerprint) || null, status: 'open', firstSeenRunId: runId, firstSeenAt: at, lastSeenRunId: runId, lastSeenAt: at, ...(rule && ignoredBy(rule)) })
          .run();
        if (!completedBefore.has(f.tool)) baseline.push(f.fingerprint);
      };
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
          goneAt: null,
          seenOutsideTests: outside.has(f.fingerprint) || null,
        };
        if (!known) {
          add(f);
          if (f.vulnerabilityId) newCves.add(f.vulnerabilityId);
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
          !known.goneAt &&
          known.seenOutsideTests === content.seenOutsideTests &&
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
        // Only a look at the code says whether a secret is in it.
        if (!completed.has(f.tool === HISTORY_TOOL ? 'gitleaks' : f.tool) || seen.has(f.fingerprint)) continue;
        if (f.kind === 'secret') {
          if (!f.goneAt && (f.status !== 'fixed' || f.markedFixedAt)) tx.update(findings).set({ goneAt: at }).where(eq(findings.id, f.id)).run();
        } else if (f.status === 'open') {
          tx.update(findings).set({ status: 'fixed', fixedAt: at, markedFixedAt: null, fixedNote: null, reopenedAt: null }).where(eq(findings.id, f.id)).run();
        } else if (f.status === 'fixed' && f.markedFixedAt && canSettle(f)) {
          tx.update(findings).set({ markedFixedAt: null }).where(eq(findings.id, f.id)).run();
        }
      }
      for (const f of results.history ?? []) {
        if (seen.has(f.fingerprint)) continue;
        const known = existing.get(f.fingerprint);
        if (!known) {
          add(f, at);
          continue;
        }
        const remembered = { seenOutsideTests: outside.has(f.fingerprint) || null };
        const content = { file: f.file, line: f.line, details: f.details, ...remembered };
        if (known.status === 'fixed') {
          // Neither a mark nor a note: an earlier version of spar closed it, just because it left the code.
          if (known.markedFixedAt || known.fixedNote) continue;
          const rule = ruleFor(f);
          tx.update(findings)
            .set({ ...content, tool: f.tool, status: 'open', fixedAt: null, reopenedAt: null, goneAt: at, ...(rule && ignoredBy(rule)) })
            .where(eq(findings.id, known.id))
            .run();
        } else {
          // Without a look at the code of its own, this leaves alone what a newer one found there.
          tx.update(findings).set(known.goneAt || completed.has('gitleaks') ? content : remembered).where(eq(findings.id, known.id)).run();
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
      if (results.history) {
        tx.update(assets).set({ historyMissed: null }).where(eq(assets.id, assetId)).run();
      } else if (results.historyMissed) {
        const since = tx.select({ missed: assets.historyMissed }).from(assets).where(eq(assets.id, assetId)).get()?.missed?.since ?? at.toISOString();
        tx.update(assets).set({ historyMissed: { reason: results.historyMissed, since } }).where(eq(assets.id, assetId)).run();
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
