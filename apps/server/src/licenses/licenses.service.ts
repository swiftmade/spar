import { Inject, Injectable, Logger } from '@nestjs/common';
import { and, eq, inArray, notInArray } from 'drizzle-orm';
import { z } from 'zod';
import { osvEcosystem } from '../advisories/ecosystems.js';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { assetProjects, assetSources, findings, packageLicenses, packages, projects } from '../db/schema.js';
import type { InventoryPackage, NormalizedFinding, ScanResults } from '../scans/results.js';
import { FindingsStore } from '../scans/findings-store.js';
import { DEFAULT_POLICY, type LicensePolicy, rankOf, verdictOf } from './policy.js';
import { licenseText } from './spdx.js';

export const LICENSES_TOOL = 'licenses';
const BATCH = 1000;
/** A version's license does not change, but a new version may not be known yet: ask again after a week. */
const RETRY_UNKNOWN_MS = 7 * 24 * 60 * 60 * 1000;

/** deps.dev's names for the ecosystems it covers. Composer is missing, but composer.lock states licenses itself. */
const SYSTEM: Record<string, string> = { npm: 'NPM', PyPI: 'PYPI', Go: 'GO', Maven: 'MAVEN', 'crates.io': 'CARGO', RubyGems: 'RUBYGEMS', NuGet: 'NUGET' };

const batchSchema = z.object({
  responses: z.array(
    z.object({
      request: z.object({ versionKey: z.object({ system: z.string(), name: z.string(), version: z.string() }) }),
      version: z.object({ licenseDetails: z.array(z.object({ license: z.string(), spdx: z.string() })).optional() }).nullish(),
    }),
  ),
  nextPageToken: z.string().optional(),
});

type Ref = { ecosystem: string; name: string; version: string };
const keyOf = (r: Ref) => `${r.ecosystem}\0${r.name}\0${r.version}`;

/**
 * Finds the license of every package in a scan, and turns copyleft ones into findings. npm and Composer
 * lockfiles name licenses; for the rest (pnpm, yarn, pip, Go…) spar asks deps.dev, Google's open package
 * index, once per package version. Only package names and versions are sent, as for OSV.
 */
@Injectable()
export class LicensesService {
  private readonly log = new Logger(LicensesService.name);

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly store: FindingsStore,
  ) {}

  /**
   * Adds licenses to the results' inventory, and findings for those its projects do not accept. If deps.dev cannot be reached,
   * what the lockfiles and the cache say still counts, but licenses are not "completed", so nothing closes.
   */
  async resolve(results: ScanResults, assetId?: number): Promise<ScanResults> {
    if (!results.inventory) return results;
    const missing = new Map<string, Ref>();
    for (const p of results.inventory) {
      const ref = refOf(p);
      if (ref && !p.licenses?.length) missing.set(keyOf(ref), ref);
    }
    const { found, complete } = await this.lookup([...missing.values()]);
    const inventory = results.inventory.map((p) => {
      if (p.licenses?.length) return p;
      const ref = refOf(p);
      const licenses = ref && found.get(keyOf(ref));
      return licenses?.length ? { ...p, licenses } : p;
    });
    return {
      ...results,
      inventory,
      findings: [...results.findings, ...copyleftFindings(inventory, this.policiesOf(assetId))],
      ...(complete ? { completed: [...results.completed, LICENSES_TOOL] } : {}),
    };
  }

  /** After a project's license rules or its assets changed: judges the packages spar already knows, without a scan. */
  reapply(assetIds: number[]): void {
    for (const assetId of assetIds) {
      const checked = this.db.select().from(assetSources).where(and(eq(assetSources.assetId, assetId), eq(assetSources.source, LICENSES_TOOL))).get();
      if (!checked) continue;
      const found = copyleftFindings(this.db.select().from(packages).where(eq(packages.assetId, assetId)).all(), this.policiesOf(assetId));
      // No longer a problem because the rules changed. That is not a fix, so it does not count as one.
      this.db
        .delete(findings)
        .where(and(eq(findings.assetId, assetId), eq(findings.kind, 'license'), eq(findings.status, 'open'), notInArray(findings.fingerprint, found.map((f) => f.fingerprint))))
        .run();
      this.store.apply(assetId, { completed: [LICENSES_TOOL], failed: [], findings: found }, new Date(), null, { rematch: true });
    }
  }

  /** The rules of every project it is in, since all of them ship it; the default for one in none. */
  private policiesOf(assetId: number | undefined): NamedPolicy[] {
    const own = assetId === undefined ? [] : this.db.select({ project: projects }).from(assetProjects).innerJoin(projects, eq(projects.id, assetProjects.projectId)).where(eq(assetProjects.assetId, assetId)).orderBy(projects.name).all();
    return own.length ? own.map(({ project: p }) => ({ project: p.name, use: p.licenseUse, allowed: p.licensesAllowed, denied: p.licensesDenied })) : [{ project: null, ...DEFAULT_POLICY }];
  }

  private async lookup(refs: Ref[]): Promise<{ found: Map<string, string[]>; complete: boolean }> {
    const found = new Map<string, string[]>();
    const stale = Date.now() - RETRY_UNKNOWN_MS;
    for (const [ecosystem, group] of Map.groupBy(refs, (r) => r.ecosystem)) {
      const names = [...new Set(group.map((r) => r.name))];
      for (let i = 0; i < names.length; i += 500) {
        const rows = this.db.select().from(packageLicenses).where(and(eq(packageLicenses.ecosystem, ecosystem), inArray(packageLicenses.name, names.slice(i, i + 500)))).all();
        for (const row of rows) if (row.licenses.length || row.checkedAt.getTime() > stale) found.set(keyOf(row), row.licenses);
      }
    }
    const unknown = refs.filter((r) => !found.has(keyOf(r)));
    if (!this.config.vulnerabilityIntel) return { found, complete: true };
    try {
      for (let i = 0; i < unknown.length; i += BATCH) {
        const batch = unknown.slice(i, i + BATCH);
        const answers = await this.ask(batch);
        const checkedAt = new Date();
        this.db.transaction((tx) => {
          for (const ref of batch) {
            const licenses = answers.get(`${SYSTEM[ref.ecosystem]}\0${ref.name}\0${ref.version}`) ?? [];
            found.set(keyOf(ref), licenses);
            tx.insert(packageLicenses)
              .values({ ...ref, licenses, checkedAt })
              .onConflictDoUpdate({ target: [packageLicenses.ecosystem, packageLicenses.name, packageLicenses.version], set: { licenses, checkedAt } })
              .run();
          }
        });
      }
      return { found, complete: true };
    } catch (e) {
      this.log.warn(`Looking up licenses failed: ${(e as Error).message}`);
      return { found, complete: false };
    }
  }

  private async ask(refs: Ref[]): Promise<Map<string, string[]>> {
    const out = new Map<string, string[]>();
    const requests = refs.map((r) => ({ versionKey: { system: SYSTEM[r.ecosystem], name: r.name, version: r.version } }));
    let pageToken: string | undefined;
    do {
      const res = await fetch(`${this.config.vulnerabilityIntel!.depsDevUrl}/v3alpha/versionbatch`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ requests, pageToken }),
        signal: AbortSignal.timeout(30_000),
      });
      if (!res.ok) throw new Error(`deps.dev answered ${res.status}`);
      const page = batchSchema.parse(await res.json());
      for (const { request, version } of page.responses) {
        const { system, name, version: v } = request.versionKey;
        // "non-standard": deps.dev could not map it to SPDX, so keep the package's own words.
        const licenses = (version?.licenseDetails ?? []).map((l) => (l.spdx && l.spdx !== 'non-standard' ? l.spdx : l.license)).filter(Boolean);
        out.set(`${system}\0${name}\0${v}`, [...new Set(licenses)]);
      }
      pageToken = page.nextPageToken || undefined;
    } while (pageToken);
    return out;
  }
}

/** The package as deps.dev knows it, or null for ecosystems it does not cover. */
function refOf(p: InventoryPackage): Ref | null {
  const ecosystem = osvEcosystem(p.type);
  if (!ecosystem || !SYSTEM[ecosystem]) return null;
  return { ecosystem, name: p.name, version: ecosystem === 'Go' ? p.version.replace(/^v?/, 'v') : p.version };
}

/** One finding per copyleft package in a lockfile, whatever number of versions of it are in there. */
type NamedPolicy = LicensePolicy & { project: string | null };

export function copyleftFindings(inventory: InventoryPackage[], policies: NamedPolicy[] = [{ project: null, ...DEFAULT_POLICY }]): NormalizedFinding[] {
  const out = new Map<string, NormalizedFinding>();
  for (const p of inventory) {
    if (!p.licenses?.length || p.dev) continue; // what never ships asks nothing of what does
    const ecosystem = osvEcosystem(p.type);
    const { project, verdict } = policies.map((policy) => ({ project: policy.project, verdict: verdictOf(p.licenses!, ecosystem, policy) })).reduce((a, b) => (rankOf(b.verdict) > rankOf(a.verdict) ? b : a));
    if (!verdict) continue;
    const license = licenseText(p.licenses, ecosystem);
    const fingerprint = `license:${p.type}:${p.target}:${p.name}:${verdict}`;
    if (out.has(fingerprint)) continue;
    out.set(fingerprint, {
      fingerprint,
      issueKey: `single:${fingerprint}`,
      kind: 'license',
      tool: LICENSES_TOOL,
      ruleId: `license.${verdict}`,
      title: `${p.name} is licensed ${license}`,
      severity: verdict === 'distribution' ? 'low' : 'medium',
      file: p.target,
      line: null,
      vulnerabilityId: null,
      details: {
        ecosystem: p.type,
        package: p.name,
        installedVersion: p.version,
        license,
        message: `${p.name} ${p.version} is ${p.direct ? 'a direct dependency' : 'in the lockfile'}, under ${license}.`,
        why:
          verdict === 'denied'
            ? `${project} doesn’t allow this license.`
            : verdict === 'network'
            ? 'Licenses like this can require you to publish the source code of software that includes the package, even when people only use it over a network, as with a web app.'
            : 'Licenses like this can require you to publish your source code when you give software that includes the package to others: an app, a download, a device. Running it on your own servers does not count as that.',
        fix: 'Ask whoever decides on licensing. If it is a problem, replace the package or buy a commercial license if its authors sell one. If it is fine, ignore this and write down why, or allow the license in the project’s license rules.',
      },
    });
  }
  return [...out.values()];
}
