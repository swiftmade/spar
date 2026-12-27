import { Inject, Injectable } from '@nestjs/common';
import { and, eq, gte, inArray, isNotNull, isNull, or, sql, type SQL } from 'drizzle-orm';
import { DB, type Db } from '../db/db.module.js';
import { SCANNER_TOOL } from '../domains/scan-output.js';
import { assetProjects, assets, assetSources, domains, type Finding, findings, type FindingStatus, ignoreRules, projects, type Severity, vulnerabilityIntel } from '../db/schema.js';
import { type AutoReason, autoReason } from './auto-ignore.js';
import { ruleKey, type IgnoreScope } from './ignore-rules.js';
import { countIssues, describeIssue, groupIssues, SEVERITY_RANK } from './grouping.js';
import { IntelService } from './intel.service.js';

/**
 * Which findings a view shows. An asset page shows everything found on that asset. A project shows findings
 * of its assets, except that a finding attributed to a more precise owner (PHP serving blog.acme.com, on a
 * host shared with the shop) shows only in that owner's projects. That attribution rule lives here only.
 */
export type IssueScope = { asset: number } | { assets: number[] };

const WEEK_MS = 7 * 24 * 60 * 60 * 1000;

/** "Unassigned": assets in no project. */
export const UNASSIGNED = 'unassigned';
/** Every asset: the issue queue spar opens on. */
export const ALL = 'all';

export type Decision = { action: 'ignore'; reason: string; scope: IgnoreScope; until: Date | null } | { action: 'fixed'; note?: string } | { action: 'reopen'; findings?: number[] } | { action: 'keep'; keep: boolean };
/** Which issues a list shows. auto: open, but put aside by spar (auto-ignore.ts); `open` leaves those out. */
export type IssueView = FindingStatus | 'auto';

/** A finding nobody has decided anything about. Every decision starts from here, so nothing of an earlier one is left. */
const UNDECIDED = { ignoredReason: null, justification: null, ignoredAt: null, ignoredUntil: null, ignoreRuleId: null, autoIgnored: false, fixedAt: null, markedFixedAt: null, fixedNote: null, reopenedAt: null };

@Injectable()
export class IssuesService {
  constructor(
    @Inject(DB) private readonly db: Db,
    private readonly intel: IntelService,
  ) {}

  private where(scope: IssueScope): SQL | undefined {
    if ('asset' in scope) return eq(findings.assetId, scope.asset);
    if (scope.assets.length === 0) return eq(findings.id, -1);
    return or(
      and(isNull(findings.attributedAssetId), inArray(findings.assetId, scope.assets)),
      inArray(findings.attributedAssetId, scope.assets),
    );
  }

  /** The issues of a view; how many spar has put aside, by reason; and where every issue in scope stands, whatever the view. */
  page(scope: IssueScope, view: IssueView) {
    const live = this.grouped(scope, 'open');
    const aside = live.filter((i) => i.autoReason);
    const autoIgnored: Partial<Record<AutoReason, number>> = {};
    for (const i of aside) autoIgnored[i.autoReason!] = (autoIgnored[i.autoReason!] ?? 0) + 1;
    const open = live.filter((i) => !i.autoReason);
    const severities: Partial<Record<Severity, number>> = {};
    for (const i of open) severities[i.severity] = (severities[i.severity] ?? 0) + 1;
    return {
      issues: view === 'auto' ? aside : view === 'open' ? open : this.grouped(scope, view),
      autoIgnored,
      standing: { open: severities, autoIgnored: aside.length, ...this.settled(scope) },
    };
  }

  /** Issues nobody has to act on, each once: with something still open it is not one, with something ignored it is not fixed. */
  private settled(scope: IssueScope) {
    const rows = this.db.selectDistinct({ assetId: findings.assetId, issueKey: findings.issueKey, status: findings.status }).from(findings).where(this.where(scope)).all();
    let ignored = 0;
    let fixed = 0;
    for (const group of Map.groupBy(rows, (r) => `${r.assetId}:${r.issueKey}`).values()) {
      const has = (s: FindingStatus) => group.some((r) => r.status === s);
      if (has('open')) continue;
      if (has('ignored')) ignored++;
      else fixed++;
    }
    return { ignored, fixed };
  }

  /** Issues in scope, most urgent first: known exploited, then severity, then likelihood of exploitation. */
  private grouped(scope: IssueScope, status: FindingStatus) {
    const rows = this.db
      .select({ finding: findings, assetName: assets.name, assetType: assets.type })
      .from(findings)
      .innerJoin(assets, eq(assets.id, findings.assetId))
      .where(and(this.where(scope), eq(findings.status, status)))
      .all();
    const intel = this.intel.lookup([...new Set(rows.map((r) => r.finding.vulnerabilityId).filter((v): v is string => !!v))]);
    const projectsOf = this.projectsByAsset();
    const isNews = this.newsSince(Date.now() - WEEK_MS);
    const unanswered = this.unanswered();
    const items = rows
      .map(({ finding, assetName, assetType }) => {
        const i = finding.vulnerabilityId ? intel.get(finding.vulnerabilityId) : undefined;
        return {
          ...present(finding),
          asset: { id: finding.assetId, name: assetName, type: assetType },
          projects: projectsOf.get(finding.attributedAssetId ?? finding.assetId) ?? [],
          isNew: isNews(finding),
          aside: status === 'open' ? autoReason(finding, { host: assetType === 'host', knownExploited: i?.knownExploited ?? false, epss: i?.epss ?? null }) : null,
          knownExploited: i?.knownExploited ?? false,
          epss: i?.epss ?? null,
          unchecked: status === 'open' ? unanswered(finding) : null,
        };
      })
      .sort(
        (a, b) =>
          Number(b.knownExploited) - Number(a.knownExploited) ||
          SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
          (b.epss ?? -1) - (a.epss ?? -1) ||
          a.title.localeCompare(b.title),
      );
    // Issues are per asset: the same vulnerable package on two assets is two things to fix.
    return [...Map.groupBy(items, (f) => `${f.asset.id}:${f.issueKey}`).values()].map((group) => {
      const [first] = group;
      const scores = group.map((f) => f.epss).filter((n): n is number => n !== null);
      const { severity, title, upgradeTo } = describeIssue(group);
      return {
        key: first.issueKey, // what Ignore and Reopen take, together with the asset id
        asset: first.asset,
        /** The projects it counts in: those of the app it is attributed to, else of its asset. */
        projects: first.projects,
        /** Appeared in the last week, and not merely with its asset's first scan. */
        isNew: group.every((f) => f.isNew),
        /** Why spar put it aside, when that holds for all of it. */
        autoReason: group.every((f) => f.aside) ? first.aside : null,
        kind: first.kind,
        severity,
        title,
        file: first.file,
        line: first.line,
        attribution: first.attribution,
        knownExploited: group.some((f) => f.knownExploited),
        epss: scores.length ? Math.max(...scores) : null,
        upgradeTo,
        /** Why the last check of its domain could not tell whether it is still there; null when it could. */
        unchecked: group.find((f) => f.unchecked)?.unchecked ?? null,
        findings: group.map(({ projects: _, isNew: __, aside: ___, unchecked: ____, ...f }) => f),
      };
    });
  }

  /** For a finding the last check of its domain did not see again, because the check got no answer: why. */
  private unanswered(): (f: Finding) => string | null {
    const last = new Map(this.db.select().from(domains).where(isNotNull(domains.incomplete)).all().map((d) => [d.assetId, d]));
    return (f) => {
      const domain = last.get(f.assetId);
      if (!domain?.lastCheckedAt || f.lastSeenAt >= domain.lastCheckedAt) return null;
      return domain.incomplete?.find((c) => f.tool === `${SCANNER_TOOL}:${c.check}`)?.reason ?? null;
    };
  }

  /** Issues fixed in the last week: every finding of theirs gone, none still open. */
  fixedThisWeek(): number {
    const ref = (f: { assetId: number; issueKey: string }) => `${f.assetId}:${f.issueKey}`;
    const columns = { assetId: findings.assetId, issueKey: findings.issueKey };
    const open = new Set(this.db.selectDistinct(columns).from(findings).where(eq(findings.status, 'open')).all().map(ref));
    return this.db
      .selectDistinct(columns)
      .from(findings)
      .where(and(eq(findings.status, 'fixed'), gte(findings.fixedAt, new Date(Date.now() - WEEK_MS))))
      .all()
      .filter((f) => !open.has(ref(f))).length;
  }

  private projectsByAsset() {
    const rows = this.db
      .select({ assetId: assetProjects.assetId, id: projects.id, name: projects.name })
      .from(assetProjects)
      .innerJoin(projects, eq(projects.id, assetProjects.projectId))
      .all();
    return new Map([...Map.groupBy(rows, (r) => r.assetId)].map(([asset, list]) => [asset, list.map(({ id, name }) => ({ id, name }))]));
  }

  /**
   * Whether a finding appeared since `since` as news. What a source finds on its first run on an asset was
   * there before spar looked, so adding a repository does not read as a bad week (as in FindingsStore.apply).
   */
  private newsSince(since: number): (f: Finding) => boolean {
    const first = new Map(this.db.select().from(assetSources).all().map((s) => [`${s.assetId}:${s.source}`, s.firstCompletedAt.getTime()]));
    return (f) => {
      const baseline = first.get(`${f.assetId}:${f.tool}`);
      return baseline !== undefined && f.firstSeenAt.getTime() > baseline && f.firstSeenAt.getTime() >= since;
    };
  }

  /**
   * Open issues by severity for every project, for unassigned assets, and for the whole organization (each
   * issue once), and which projects have something exploited in the wild. One query over a few columns, grouped in memory.
   */
  summary() {
    const membership = Map.groupBy(this.db.select().from(assetProjects).all(), (m) => m.assetId);
    const all = this.db
      .select({
        assetId: findings.assetId,
        attributedAssetId: findings.attributedAssetId,
        issueKey: findings.issueKey,
        severity: findings.severity,
        kind: findings.kind,
        ruleId: findings.ruleId,
        file: findings.file,
        locations: sql<string | null>`case when ${findings.kind} = 'secret' then ${findings.details} ->> 'locations' end`,
        vulnerabilityId: findings.vulnerabilityId,
        keepOpen: findings.keepOpen,
        dev: sql<number | null>`${findings.details} ->> 'dev'`,
        fixedVersion: sql<string | null>`${findings.details} ->> 'fixedVersion'`,
        assetType: assets.type,
        knownExploited: vulnerabilityIntel.knownExploited,
        epss: vulnerabilityIntel.epss,
      })
      .from(findings)
      .innerJoin(assets, eq(assets.id, findings.assetId))
      .leftJoin(vulnerabilityIntel, eq(vulnerabilityIntel.id, findings.vulnerabilityId))
      .where(eq(findings.status, 'open'))
      .all()
      .map((f) => ({ ...f, issueKey: `${f.assetId}:${f.issueKey}` }));
    const aside = (f: (typeof all)[number]) => autoReason({ ...f, details: { dev: f.dev === 1, fixedVersion: f.fixedVersion, locations: f.locations && JSON.parse(f.locations) } }, { host: f.assetType === 'host', knownExploited: !!f.knownExploited, epss: f.epss });
    const open = groupIssues(all).filter((group) => !group.every(aside)).flat();

    const byProject = new Map<number | typeof UNASSIGNED, typeof open>();
    const byAsset = Map.groupBy(open, (f) => f.assetId);
    for (const f of open) {
      const owner = f.attributedAssetId ?? f.assetId;
      const projects: Array<number | typeof UNASSIGNED> = membership.get(owner)?.map((m) => m.projectId) ?? [UNASSIGNED];
      for (const p of projects) byProject.set(p, [...(byProject.get(p) ?? []), f]);
    }
    return {
      total: countIssues(open),
      perProject: new Map([...byProject].map(([p, rows]) => [p, countIssues(rows)])),
      exploitedProjects: new Set([...byProject].filter(([, rows]) => rows.some((f) => f.knownExploited)).map(([p]) => p)),
      perAsset: new Map([...byAsset].map(([a, rows]) => [a, countIssues(rows)])),
    };
  }

  /** The asset ids a project's issue list covers; for "unassigned", the assets in no project. */
  scopeOf(project: number | typeof UNASSIGNED | typeof ALL): number[] {
    if (project === ALL) return this.db.select({ id: assets.id }).from(assets).all().map((a) => a.id);
    if (project !== UNASSIGNED) {
      return this.db.select({ id: assetProjects.assetId }).from(assetProjects).where(eq(assetProjects.projectId, project)).all().map((r) => r.id);
    }
    const assigned = new Set(this.db.select({ id: assetProjects.assetId }).from(assetProjects).all().map((r) => r.id));
    return this.db.select({ id: assets.id }).from(assets).all().map((a) => a.id).filter((id) => !assigned.has(id));
  }

  /** One decision about many issues; how many it changed. All or nothing: one transaction. */
  decide(issues: Array<{ assetId: number; key: string }>, decision: Decision): number {
    return this.db.transaction((tx) => {
      const at = new Date();
      // Reopening undoes what a person decided, not what a scan saw.
      const from = decision.action === 'reopen' ? or(eq(findings.status, 'ignored'), and(eq(findings.status, 'fixed'), isNotNull(findings.markedFixedAt))) : eq(findings.status, 'open');
      const only = decision.action === 'reopen' && decision.findings ? new Set(decision.findings) : null;
      const targets = issues
        .map((i) => ({ ...i, rows: tx.select().from(findings).where(and(eq(findings.assetId, i.assetId), eq(findings.issueKey, i.key), from)).all().filter((f) => !only || only.has(f.id)) }))
        .filter((t) => t.rows.length > 0);
      for (const { assetId, key, rows } of targets) {
        const members = inArray(findings.id, rows.map((f) => f.id));
        if (decision.action === 'keep') {
          tx.update(findings).set({ keepOpen: decision.keep }).where(members).run();
        } else if (decision.action === 'fixed') {
          tx.update(findings).set({ ...UNDECIDED, status: 'fixed', fixedAt: at, markedFixedAt: at, fixedNote: decision.note || null }).where(members).run();
        } else if (decision.action === 'reopen') {
          // Ignored with a rule: the rule goes, and everything it hid is back.
          const rules = [...new Set(rows.map((f) => f.ignoreRuleId).filter((r) => r !== null))];
          tx.update(findings).set({ ...UNDECIDED, status: 'open' }).where(or(members, and(inArray(findings.ignoreRuleId, rules), eq(findings.status, 'ignored')))).run();
          tx.delete(ignoreRules).where(inArray(ignoreRules.id, rules)).run();
        } else {
          const { reason, until, scope } = decision;
          const ignored = { ...UNDECIDED, status: 'ignored' as const, ignoredReason: reason, ignoredAt: at, ignoredUntil: until };
          tx.update(findings).set(ignored).where(members).run();
          for (const match of new Set(rows.map((f) => ruleKey(f, scope)).filter((m) => m !== null))) {
            const rule = tx.insert(ignoreRules).values({ assetId, match, reason, until }).onConflictDoUpdate({ target: [ignoreRules.assetId, ignoreRules.match], set: { reason, until } }).returning().get();
            const covered = tx.select().from(findings).where(and(eq(findings.assetId, assetId), eq(findings.kind, rows[0].kind), inArray(findings.status, ['open', 'ignored']))).all();
            for (const f of covered) {
              const mine = f.issueKey === key && rows.some((r) => r.id === f.id);
              // What was ignored for a reason of its own keeps it; what an earlier version of this rule covered follows it.
              if (ruleKey(f, scope) === match && (mine || f.status === 'open' || f.ignoreRuleId === rule.id)) tx.update(findings).set({ ...ignored, ignoreRuleId: rule.id }).where(eq(findings.id, f.id)).run();
            }
          }
        }
      }
      return targets.length;
    });
  }

  /** Ignores one issue on one asset: every finding in it, or only those given. Fixed findings stay fixed. */
  setStatus(assetId: number, key: string, from: FindingStatus, set: Pick<Finding, 'status' | 'ignoredReason' | 'justification' | 'ignoredAt'>, only?: number[]): boolean {
    return (
      this.db
        .update(findings)
        .set({ ...UNDECIDED, ...set })
        .where(and(eq(findings.assetId, assetId), eq(findings.issueKey, key), eq(findings.status, from), only && inArray(findings.id, only)))
        .run().changes > 0
    );
  }
}

function present(f: Finding) {
  const { assetId: _, attributedAssetId: __, fingerprint: ___, firstSeenRunId: ____, lastSeenRunId: _____, ...rest } = f;
  return rest;
}

export type SeverityCounts = Partial<Record<Severity, number>>;
