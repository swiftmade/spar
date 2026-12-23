import { Inject, Injectable } from '@nestjs/common';
import { and, eq, gte, inArray, isNotNull, isNull, or, type SQL } from 'drizzle-orm';
import { DB, type Db } from '../db/db.module.js';
import { assetProjects, assets, assetSources, type Finding, findings, type FindingStatus, projects, type Severity, vulnerabilityIntel } from '../db/schema.js';
import { countIssues, describeIssue, SEVERITY_RANK } from './grouping.js';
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

export type Decision = { action: 'ignore'; reason: string } | { action: 'fixed' } | { action: 'reopen' };

const UNDECIDED = { ignoredReason: null, justification: null, ignoredAt: null, fixedAt: null, markedFixedAt: null, reopenedAt: null };
const OUTCOME = {
  ignore: (at: Date, reason: string | null) => ({ ...UNDECIDED, status: 'ignored' as const, ignoredReason: reason, ignoredAt: at }),
  fixed: (at: Date) => ({ ...UNDECIDED, status: 'fixed' as const, fixedAt: at, markedFixedAt: at }),
  reopen: () => ({ ...UNDECIDED, status: 'open' as const }),
};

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

  /** Issues in scope, most urgent first: known exploited, then severity, then likelihood of exploitation. */
  list(scope: IssueScope, status: FindingStatus) {
    const rows = this.db
      .select({ finding: findings, assetName: assets.name, assetType: assets.type })
      .from(findings)
      .innerJoin(assets, eq(assets.id, findings.assetId))
      .where(and(this.where(scope), eq(findings.status, status)))
      .all();
    const intel = this.intel.lookup([...new Set(rows.map((r) => r.finding.vulnerabilityId).filter((v): v is string => !!v))]);
    const projectsOf = this.projectsByAsset();
    const isNews = this.newsSince(Date.now() - WEEK_MS);
    const items = rows
      .map(({ finding, assetName, assetType }) => {
        const i = finding.vulnerabilityId ? intel.get(finding.vulnerabilityId) : undefined;
        return {
          ...present(finding),
          asset: { id: finding.assetId, name: assetName, type: assetType },
          projects: projectsOf.get(finding.attributedAssetId ?? finding.assetId) ?? [],
          isNew: isNews(finding),
          knownExploited: i?.knownExploited ?? false,
          epss: i?.epss ?? null,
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
        kind: first.kind,
        severity,
        title,
        file: first.file,
        line: first.line,
        attribution: first.attribution,
        knownExploited: group.some((f) => f.knownExploited),
        epss: scores.length ? Math.max(...scores) : null,
        upgradeTo,
        findings: group.map(({ projects: _, isNew: __, ...f }) => f),
      };
    });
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
    const open = this.db
      .select({
        assetId: findings.assetId,
        attributedAssetId: findings.attributedAssetId,
        issueKey: findings.issueKey,
        severity: findings.severity,
        knownExploited: vulnerabilityIntel.knownExploited,
      })
      .from(findings)
      .leftJoin(vulnerabilityIntel, eq(vulnerabilityIntel.id, findings.vulnerabilityId))
      .where(eq(findings.status, 'open'))
      .all()
      .map((f) => ({ ...f, issueKey: `${f.assetId}:${f.issueKey}` }));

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
    const set = OUTCOME[decision.action](new Date(), decision.action === 'ignore' ? decision.reason : null);
    // Reopening undoes what a person decided, not what a scan saw.
    const from = decision.action === 'reopen' ? or(eq(findings.status, 'ignored'), and(eq(findings.status, 'fixed'), isNotNull(findings.markedFixedAt))) : eq(findings.status, 'open');
    return this.db.transaction((tx) => issues.filter((i) => tx.update(findings).set(set).where(and(eq(findings.assetId, i.assetId), eq(findings.issueKey, i.key), from)).run().changes > 0).length);
  }

  /** Ignores one issue on one asset: every finding in it, or only those given. Fixed findings stay fixed. */
  setStatus(assetId: number, key: string, from: FindingStatus, set: Pick<Finding, 'status' | 'ignoredReason' | 'justification' | 'ignoredAt'>, only?: number[]): boolean {
    return (
      this.db
        .update(findings)
        .set(set)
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
