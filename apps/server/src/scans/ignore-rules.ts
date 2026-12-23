import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnApplicationShutdown } from '@nestjs/common';
import { and, eq, inArray, lte } from 'drizzle-orm';
import { osvEcosystem } from '../advisories/ecosystems.js';
import { DB, type Db } from '../db/db.module.js';
import { type Finding, findings, type FindingKind, type IgnoreRule, ignoreRules, vulnerabilityIntel } from '../db/schema.js';

/** How far a decision to ignore reaches. issue: only what is there now. file, asset: also what is found later. */
export type IgnoreScope = 'issue' | 'file' | 'asset';

interface Matchable {
  kind: FindingKind;
  ruleId: string;
  file: string | null;
  vulnerabilityId: string | null;
  details: Record<string, unknown>;
}

type Reader = Pick<Db, 'select'>;

/**
 * What a rule of this scope covers, given one finding; null when there is nothing wider than the finding itself.
 * Leaked secrets reach no further than their file: ignoring every key a repository will ever leak is never meant.
 */
export function ruleKey(f: Matchable, scope: IgnoreScope): string | null {
  if (scope === 'issue') return null;
  if (f.kind === 'dependency') {
    const type = String(f.details.ecosystem ?? '');
    return `package:${osvEcosystem(type) ?? type}:${String(f.details.package)}`;
  }
  if (!['code', 'secret', 'iac'].includes(f.kind)) return null;
  if (scope === 'asset' && f.kind !== 'secret') return `rule:${f.kind}:${f.ruleId}`;
  return f.file ? `file:${f.kind}:${f.ruleId}:${f.file}` : null;
}

/** The rule on this asset that covers a finding. None does once its vulnerability is exploited in the wild. */
export function ruleFinder(db: Reader, assetId: number, now = new Date()): (f: Matchable) => IgnoreRule | undefined {
  const rules = new Map(
    db.select().from(ignoreRules).where(eq(ignoreRules.assetId, assetId)).all()
      .filter((r) => !r.until || r.until > now)
      .map((r) => [r.match, r]),
  );
  if (rules.size === 0) return () => undefined;
  return (f) => {
    const rule = (['asset', 'file'] as const).map((s) => rules.get(ruleKey(f, s) ?? '')).find((r) => r);
    if (!rule || !f.vulnerabilityId) return rule;
    const intel = db.select({ exploited: vulnerabilityIntel.knownExploited }).from(vulnerabilityIntel).where(eq(vulnerabilityIntel.id, f.vulnerabilityId)).get();
    return intel?.exploited ? undefined : rule;
  };
}

/** What a finding is given when a rule, not a person looking at it, ignores it. */
export const ignoredBy = (rule: IgnoreRule): Partial<Finding> => ({ status: 'ignored', ignoredReason: rule.reason, ignoredUntil: rule.until, ignoredAt: new Date(), ignoreRuleId: rule.id, autoIgnored: true });

/** Brings back what was ignored for a while, and what a rule ignored that has since been exploited in the wild. */
@Injectable()
export class IgnoreRulesService implements OnApplicationBootstrap, OnApplicationShutdown {
  private readonly log = new Logger(IgnoreRulesService.name);
  private timer?: NodeJS.Timeout;

  constructor(@Inject(DB) private readonly db: Db) {}

  onApplicationBootstrap() {
    const tick = () => {
      try {
        this.sweep();
      } catch (e) {
        this.log.warn(`Reopening ignored issues failed: ${(e as Error).message}`);
      }
    };
    this.timer = setInterval(tick, 60 * 60 * 1000);
    this.timer.unref();
    tick();
  }

  onApplicationShutdown() {
    clearInterval(this.timer);
  }

  /** The reason (and date) stay on the finding, so whoever sees it again knows what was said. */
  sweep(now = new Date()): void {
    this.db.transaction((tx) => {
      tx.update(findings).set({ status: 'open', ignoredAt: null, ignoreRuleId: null, autoIgnored: false }).where(and(eq(findings.status, 'ignored'), lte(findings.ignoredUntil, now))).run();
      tx.delete(ignoreRules).where(lte(ignoreRules.until, now)).run();
      const exploited = tx.select({ id: vulnerabilityIntel.id }).from(vulnerabilityIntel).where(eq(vulnerabilityIntel.knownExploited, true));
      tx.update(findings).set({ status: 'open', ignoredAt: null }).where(and(eq(findings.status, 'ignored'), eq(findings.autoIgnored, true), inArray(findings.vulnerabilityId, exploited))).run();
    });
  }
}
