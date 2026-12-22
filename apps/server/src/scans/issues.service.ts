import { Inject, Injectable } from '@nestjs/common';
import { and, eq, inArray, isNull, or, type SQL } from 'drizzle-orm';
import { DB, type Db } from '../db/db.module.js';
import { assetProjects, assets, type Finding, findings, type FindingStatus, type Severity } from '../db/schema.js';
import { countIssues, describeIssue, SEVERITY_RANK } from './grouping.js';
import { IntelService } from './intel.service.js';

/**
 * Which findings a view shows. An asset page shows everything found on that asset. A project shows findings
 * of its assets, except that a finding attributed to a more precise owner (PHP serving blog.acme.com, on a
 * host shared with the shop) shows only in that owner's projects. That attribution rule lives here only.
 */
export type IssueScope = { asset: number } | { assets: number[] };

/** "Unassigned": assets in no project. */
export const UNASSIGNED = 'unassigned';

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
    const items = rows
      .map(({ finding, assetName, assetType }) => {
        const i = finding.vulnerabilityId ? intel.get(finding.vulnerabilityId) : undefined;
        return {
          ...present(finding),
          asset: { id: finding.assetId, name: assetName, type: assetType },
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
        kind: first.kind,
        severity,
        title,
        file: first.file,
        line: first.line,
        attribution: first.attribution,
        knownExploited: group.some((f) => f.knownExploited),
        epss: scores.length ? Math.max(...scores) : null,
        upgradeTo,
        findings: group,
      };
    });
  }

  /**
   * Open issues by severity for every project, for unassigned assets, and for the whole organization (each
   * issue once). One query over a few columns, grouped in memory.
   */
  summary() {
    const membership = Map.groupBy(this.db.select().from(assetProjects).all(), (m) => m.assetId);
    const open = this.db
      .select({
        assetId: findings.assetId,
        attributedAssetId: findings.attributedAssetId,
        issueKey: findings.issueKey,
        severity: findings.severity,
      })
      .from(findings)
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
      perAsset: new Map([...byAsset].map(([a, rows]) => [a, countIssues(rows)])),
    };
  }

  /** The asset ids a project's issue list covers; for "unassigned", the assets in no project. */
  scopeOf(project: number | typeof UNASSIGNED): number[] {
    if (project !== UNASSIGNED) {
      return this.db.select({ id: assetProjects.assetId }).from(assetProjects).where(eq(assetProjects.projectId, project)).all().map((r) => r.id);
    }
    const assigned = new Set(this.db.select({ id: assetProjects.assetId }).from(assetProjects).all().map((r) => r.id));
    return this.db.select({ id: assets.id }).from(assets).all().map((a) => a.id).filter((id) => !assigned.has(id));
  }

  /** Ignores or reopens one issue on one asset, every finding in it together; fixed findings stay fixed. */
  setStatus(assetId: number, key: string, from: FindingStatus, set: Pick<Finding, 'status' | 'ignoredReason'>): boolean {
    return (
      this.db
        .update(findings)
        .set(set)
        .where(and(eq(findings.assetId, assetId), eq(findings.issueKey, key), eq(findings.status, from)))
        .run().changes > 0
    );
  }
}

function present(f: Finding) {
  const { assetId: _, attributedAssetId: __, fingerprint: ___, firstSeenRunId: ____, lastSeenRunId: _____, ...rest } = f;
  return rest;
}

export type SeverityCounts = Partial<Record<Severity, number>>;
