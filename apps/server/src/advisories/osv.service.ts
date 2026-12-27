import { Inject, Injectable, Logger } from '@nestjs/common';
import { eq, inArray } from 'drizzle-orm';
import { z } from 'zod';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { type AdvisoryData, advisories, packages, type Severity } from '../db/schema.js';
import { issueKeyFor } from '../scans/grouping.js';
import type { InventoryPackage, NormalizedFinding, ScanResults } from '../scans/results.js';
import { cvss3Score } from './cvss.js';
import { osvEcosystem, osvVersion } from './ecosystems.js';

export const OSV_TOOL = 'osv';
const BATCH = 1000; // OSV's limit per querybatch request
const MAX_ROUNDS = 50; // requests for one batch: far more than real packages need
const MAX_STALLED = 3; // of those, in a row without getting any further
const FETCH_CONCURRENCY = 8;
const TIMEOUT_MS = 30_000;
const BATCH_TIMEOUT_MS = 40_000; // OSV matches a batch for up to 35 s, then answers with what it has (its query_affected.go, see query())

const batchSchema = z.object({
  results: z.array(z.object({ vulns: z.array(z.object({ id: z.string(), modified: z.string() })).optional(), next_page_token: z.string().nullish() })),
});
const vulnSchema = z.object({
  id: z.string(),
  modified: z.string(),
  aliases: z.array(z.string()).optional(),
  summary: z.string().optional(),
  details: z.string().optional(),
  published: z.string().optional(),
  withdrawn: z.string().optional(),
  severity: z.array(z.object({ type: z.string(), score: z.string() })).optional(),
  database_specific: z.object({ severity: z.string().optional() }).loose().optional(),
  references: z.array(z.object({ type: z.string(), url: z.string() })).optional(),
  affected: z
    .array(
      z.object({
        package: z.object({ ecosystem: z.string(), name: z.string() }).optional(),
        ranges: z.array(z.object({ events: z.array(z.record(z.string(), z.string())) })).optional(),
      }),
    )
    .optional(),
});

/**
 * Matches package inventories against OSV (osv.dev), the open database that aggregates GitHub's, PyPA's,
 * Go's, RustSec's and other advisory sources. spar does this itself, daily and after every scan, so a new
 * advisory reaches every repository within a day, not at its next CI scan. OSV does the version matching,
 * so spar does not reimplement each ecosystem's version rules.
 *
 * One vulnerability often has several advisories (a GHSA and a PYSEC for one CVE): they are merged through
 * their aliases into one finding, named by its CVE when there is one, as trivy names it, so KEV and EPSS
 * apply and fingerprints stay the same as trivy's.
 */
@Injectable()
export class OsvService {
  private readonly log = new Logger(OsvService.name);

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
  ) {}

  get enabled(): boolean {
    return !!this.config.vulnerabilityIntel;
  }

  /**
   * Replaces trivy's dependency findings with OSV's for every package OSV covers, when the results carry an
   * inventory. If OSV cannot be reached, or its answer is incomplete or makes no sense, the results stay as trivy
   * made them and name OSV as failed: nothing is lost, and the next daily match catches up.
   */
  async resolve(results: ScanResults): Promise<ScanResults> {
    if (!this.enabled || !results.inventory) return results;
    let matched: NormalizedFinding[];
    try {
      matched = await this.findingsFor(results.inventory);
    } catch (e) {
      this.fail(e);
      return { ...results, failed: [...results.failed, OSV_TOOL] };
    }
    const covered = (f: NormalizedFinding) => f.kind === 'dependency' && f.tool === 'trivy' && osvEcosystem(f.details.ecosystem as string | null) !== null;
    return { ...results, findings: [...results.findings.filter((f) => !covered(f)), ...matched], completed: [...results.completed, OSV_TOOL] };
  }

  /**
   * Matches the stored inventory of one asset again: how new advisories reach repositories between scans. When that
   * fails, the results only name OSV as failed: applying them closes nothing and notes the failure on the asset.
   */
  async rematch(assetId: number): Promise<ScanResults | null> {
    if (!this.enabled) return null;
    const inventory = this.db.select().from(packages).where(eq(packages.assetId, assetId)).all();
    if (inventory.length === 0) return null;
    try {
      return { completed: [OSV_TOOL], failed: [], findings: await this.findingsFor(inventory) };
    } catch (e) {
      this.fail(e);
      return { completed: [], failed: [OSV_TOOL], findings: [] };
    }
  }

  /** Assets with an inventory, for the daily match. */
  assetsWithInventory(): number[] {
    return this.db.selectDistinct({ id: packages.assetId }).from(packages).all().map((r) => r.id);
  }

  /** The advisories' own words, longest first: one for the same vulnerability often says more than another. Null if there are none. */
  async textOf(ids: string[]): Promise<string | null> {
    if (!this.enabled) return null;
    const found = await Promise.allSettled(ids.slice(0, 4).map((id) => this.get(`/vulns/${encodeURIComponent(id)}`)));
    const texts = found
      .flatMap((r) => (r.status === 'fulfilled' ? [vulnSchema.parse(r.value)] : []))
      .map((v) => [v.summary, v.details].filter(Boolean).join('\n\n'))
      .filter(Boolean)
      .sort((a, b) => b.length - a.length);
    return texts[0] ?? null;
  }

  private fail(e: unknown) {
    this.log.warn(`Matching packages against OSV failed: ${(e as Error).message}`);
  }

  async findingsFor(inventory: InventoryPackage[]): Promise<NormalizedFinding[]> {
    const queries = new Map<string, { ecosystem: string; name: string; version: string }>();
    for (const p of inventory) {
      const ecosystem = osvEcosystem(p.type);
      if (ecosystem) queries.set(`${ecosystem}\0${p.name}\0${p.version}`, { ecosystem, name: p.name, version: osvVersion(ecosystem, p.version) });
    }
    const hits = await this.query([...queries.values()]);
    const byKey = new Map([...queries.keys()].map((k, i) => [k, hits[i]]));
    const details = await this.advisories(new Map(hits.flat().map((h) => [h.id, h.modified])));

    const out = new Map<string, NormalizedFinding>();
    for (const p of inventory) {
      const ecosystem = osvEcosystem(p.type);
      if (!ecosystem) continue;
      const found = (byKey.get(`${ecosystem}\0${p.name}\0${p.version}`) ?? []).map((h) => details.get(h.id)).filter((a): a is Advisory => !!a && !a.data.withdrawn);
      for (const group of mergeAliases(found)) {
        const f = toFinding(p, ecosystem, group);
        out.set(f.fingerprint, f);
      }
    }
    return [...out.values()];
  }

  /**
   * The advisories of each query, in the order of the queries. OSV pages its answer when one query, or all of a
   * request together, match too many; each unfinished query then has its own token. Throws rather than return part
   * of an answer: an advisory missing here is taken for fixed.
   *
   * A query OSV did not get to before its time ran out gets its own token back. Its documentation does not say so;
   * its server's source does (google/osv.dev, go/internal/api/query_affected.go, read in December 2026).
   */
  private async query(queries: Array<{ ecosystem: string; name: string; version: string }>): Promise<Array<Array<{ id: string; modified: string }>>> {
    const found = queries.map(() => new Map<string, string>());
    for (let i = 0; i < queries.length; i += BATCH) {
      let pending: Array<{ index: number; token?: string }> = queries.slice(i, i + BATCH).map((_, n) => ({ index: i + n }));
      let stalled = 0;
      for (let round = 1; pending.length; round++) {
        if (round > MAX_ROUNDS) throw new Error(`OSV did not finish its answer in ${MAX_ROUNDS} requests`);
        const body = {
          queries: pending.map(({ index, token }) => {
            const { ecosystem, name, version } = queries[index];
            return { package: { ecosystem, name }, version, page_token: token };
          }),
        };
        const { results } = batchSchema.parse(await this.post('/querybatch', body));
        if (results.length !== pending.length) throw new Error(`OSV sent ${results.length} results for ${pending.length} packages`);
        const next = pending.flatMap(({ index }, n) => {
          for (const v of results[n].vulns ?? []) found[index].set(v.id, v.modified);
          const token = results[n].next_page_token;
          return token ? [{ index, token }] : [];
        });
        stalled = next.length === pending.length && next.every((q, n) => q.token === pending[n].token) ? stalled + 1 : 0;
        if (stalled === MAX_STALLED) throw new Error('OSV keeps sending the same page');
        pending = next;
      }
    }
    return found.map((vulns) => [...vulns].map(([id, modified]) => ({ id, modified })));
  }

  /** Advisory details, from the cache unless OSV modified them since. */
  private async advisories(wanted: Map<string, string>): Promise<Map<string, Advisory>> {
    const ids = [...wanted.keys()];
    const cached = new Map<string, Advisory>();
    for (let i = 0; i < ids.length; i += 500) {
      for (const row of this.db.select().from(advisories).where(inArray(advisories.id, ids.slice(i, i + 500))).all()) cached.set(row.id, row);
    }
    const stale = ids.filter((id) => cached.get(id)?.modified !== wanted.get(id));
    for (let i = 0; i < stale.length; i += FETCH_CONCURRENCY) {
      const fetched = await Promise.all(
        stale.slice(i, i + FETCH_CONCURRENCY).map(async (id) => {
          const v = vulnSchema.parse(await this.get(`/vulns/${encodeURIComponent(id)}`));
          if (v.id !== id) throw new Error(`OSV sent ${v.id} for ${id}`);
          return v;
        }),
      );
      for (const v of fetched) {
        const row = { id: v.id, modified: v.modified, data: summarize(v) };
        this.db.insert(advisories).values(row).onConflictDoUpdate({ target: advisories.id, set: row }).run();
        cached.set(v.id, row);
      }
    }
    return cached;
  }

  private async post(path: string, body: unknown): Promise<unknown> {
    return this.request(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }, BATCH_TIMEOUT_MS);
  }

  private async get(path: string): Promise<unknown> {
    return this.request(path, {});
  }

  private async request(path: string, init: RequestInit, timeoutMs = TIMEOUT_MS): Promise<unknown> {
    const res = await fetch(`${this.config.vulnerabilityIntel!.osvUrl}${path}`, { ...init, signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) throw new Error(`OSV answered ${res.status} for ${path.split('?')[0]}`);
    return res.json();
  }
}

type Advisory = { id: string; modified: string; data: AdvisoryData };

function summarize(v: z.infer<typeof vulnSchema>): AdvisoryData {
  const fixed: Record<string, string[]> = {};
  for (const a of v.affected ?? []) {
    if (!a.package) continue;
    const key = `${a.package.ecosystem}:${a.package.name}`;
    for (const r of a.ranges ?? []) for (const e of r.events) if (e.fixed) (fixed[key] ??= []).push(e.fixed);
  }
  return {
    aliases: v.aliases ?? [],
    summary: v.summary ?? null,
    published: v.published ?? null,
    withdrawn: !!v.withdrawn,
    ratedSeverity: v.database_specific?.severity?.toLowerCase() ?? null,
    cvssV3: v.severity?.find((s) => s.type === 'CVSS_V3')?.score ?? null,
    url: v.references?.find((r) => r.type === 'ADVISORY')?.url ?? v.references?.[0]?.url ?? null,
    fixed,
  };
}

/** Advisories for one package that describe the same vulnerability (linked by id or alias), grouped. */
export function mergeAliases(found: Advisory[]): Advisory[][] {
  const groups: Array<{ names: Set<string>; members: Advisory[] }> = [];
  for (const a of found) {
    const names = [a.id, ...a.data.aliases];
    const hit = groups.filter((g) => names.some((n) => g.names.has(n)));
    const target = hit[0] ?? { names: new Set<string>(), members: [] };
    if (!hit.length) groups.push(target);
    for (const other of hit.slice(1)) {
      other.names.forEach((n) => target.names.add(n));
      target.members.push(...other.members);
      groups.splice(groups.indexOf(other), 1);
    }
    names.forEach((n) => target.names.add(n));
    target.members.push(a);
  }
  return groups.map((g) => g.members);
}

const RATED: Record<string, Severity> = { critical: 'critical', high: 'high', moderate: 'medium', medium: 'medium', low: 'low' };

function severityOf(group: Advisory[]): { severity: Severity; rated: boolean } {
  if (group.some((a) => a.id.startsWith('MAL-'))) return { severity: 'critical', rated: true }; // the package itself is malware
  for (const a of group) if (a.data.ratedSeverity && RATED[a.data.ratedSeverity]) return { severity: RATED[a.data.ratedSeverity], rated: true };
  for (const a of group) {
    const score = a.data.cvssV3 ? cvss3Score(a.data.cvssV3) : null;
    if (score !== null) return { severity: score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'info', rated: true };
  }
  return { severity: 'medium', rated: false };
}

function toFinding(p: InventoryPackage, ecosystem: string, group: Advisory[]): NormalizedFinding {
  const ids = [...new Set(group.flatMap((a) => [a.id, ...a.data.aliases]))];
  // Named as trivy names it: the CVE if there is one, else GitHub's id, else the first.
  const id = ids.filter((i) => i.startsWith('CVE-')).sort()[0] ?? ids.find((i) => i.startsWith('GHSA-')) ?? group[0].id;
  const fixes = [...new Set(group.flatMap((a) => a.data.fixed[`${ecosystem}:${p.name}`] ?? []))];
  const { severity, rated } = severityOf(group);
  const fingerprint = `dependency:${p.type}:${p.target}:${p.name}:${id}`;
  const details = {
    ecosystem: p.type,
    package: p.name,
    installedVersion: p.version,
    fixedVersion: fixes.length ? fixes.join(', ') : null,
    url: group.find((a) => a.data.url)?.data.url ?? `https://osv.dev/vulnerability/${group[0].id}`,
    advisories: group.map((a) => a.id),
    published: group.map((a) => a.data.published).filter(Boolean).sort()[0] ?? null,
    direct: p.direct,
    ...(p.dev ? { dev: true } : {}),
    ...(rated ? {} : { severityNote: 'Not rated by its advisories: shown as medium.' }),
  };
  return {
    fingerprint,
    issueKey: issueKeyFor({ kind: 'dependency', file: p.target, fingerprint, details }),
    kind: 'dependency',
    tool: OSV_TOOL,
    ruleId: id,
    title: group.find((a) => a.data.summary)?.data.summary ?? id,
    severity,
    file: p.target,
    line: null,
    vulnerabilityId: id,
    details,
  };
}
