import { MAX_LOCATIONS } from './auto-ignore.js';
import { createHash } from 'node:crypto';
import { unzipSync } from 'fflate';
import { z } from 'zod';
import type { FindingKind, HistoryMissed, PackageUse, Severity } from '../db/schema.js';
import { issueKeyFor } from './grouping.js';

/**
 * Reads the `spar-results` artifact that swiftmade/spar-action leaves on each run, and turns the scanners'
 * own JSON reports into findings with stable fingerprints. The artifact comes from CI, so everything in it
 * is validated, and limits are enforced, before spar uses it.
 */

export const TOOLS = ['trivy', 'opengrep', 'gitleaks'] as const;
export type Tool = (typeof TOOLS)[number];
/** gitleaks looking through git history: a source of its own, as it runs less often than the look at the code. */
export const HISTORY_TOOL = 'gitleaks-history';

export interface NormalizedFinding {
  fingerprint: string;
  issueKey: string;
  kind: FindingKind;
  /** trivy, opengrep, gitleaks for repositories; spar-scan for domains. */
  tool: string;
  ruleId: string;
  title: string;
  severity: Severity;
  file: string | null;
  line: number | null;
  vulnerabilityId: string | null;
  details: Record<string, unknown>;
}

export interface ScanResults {
  /** Tools that completed: only their findings may be marked fixed when absent. */
  completed: string[];
  failed: string[];
  findings: NormalizedFinding[];
  /** Secrets in git history, those still in the code included. Missing when nobody looked: only weekly scans do. */
  history?: NormalizedFinding[];
  /** Set when a weekly scan did not get to look at git history: the checkout was not in full, or it went wrong. */
  historyMissed?: HistoryMissed['reason'];
  /** Every package trivy found (spar-action ≥ 1.2 sends them), for matching against new advisories later. */
  inventory?: InventoryPackage[];
}

export interface InventoryPackage {
  /** trivy's package type (npm, pip, gomod…) and the lockfile or manifest it is in. */
  type: string;
  target: string;
  name: string;
  version: string;
  direct: boolean;
  /** Only used to build or test. */
  dev?: boolean;
  via?: Array<Array<{ name: string; version: string }>> | null;
  usedIn?: PackageUse | null;
  purl?: string | null;
  licenses?: string[] | null;
}

const MAX_PACKAGES = 100_000;

const MAX_UNZIPPED_BYTES = 100 * 1024 * 1024;
const MAX_FINDINGS = 20_000;
const MAX_HISTORY = 1_000;

const toolStatus = z.object({ version: z.string(), status: z.enum(['ok', 'failed']) });
const manifestSchema = z.object({
  schema: z.literal(1),
  tools: z.object({ trivy: toolStatus, opengrep: toolStatus, gitleaks: toolStatus }),
  /** How looking for secrets in git history went. Missing when that was not due, and from older actions. */
  history: z.enum(['ok', 'shallow', 'failed']).nullish().catch(null),
});

const trivySchema = z.object({
  Results: z
    .array(
      z.object({
        Target: z.string(),
        Type: z.string().optional(),
        Packages: z
          .array(z.object({ ID: z.string().optional(), Name: z.string().max(500), Version: z.string().max(200).optional(), Dev: z.boolean().optional(), DependsOn: z.array(z.string()).nullish(), Relationship: z.string().optional(), Identifier: z.object({ PURL: z.string().max(1000).optional() }).optional(), Licenses: z.array(z.string().max(500)).max(50).nullish() }))
          .nullish(),
        Vulnerabilities: z
          .array(
            z.object({
              VulnerabilityID: z.string(),
              PkgName: z.string(),
              InstalledVersion: z.string().optional(),
              FixedVersion: z.string().optional(),
              Severity: z.string(),
              Title: z.string().optional(),
              PrimaryURL: z.string().optional(),
            }),
          )
          .nullish(),
        Misconfigurations: z
          .array(
            z.object({
              ID: z.string(),
              Title: z.string().optional(),
              Message: z.string().optional(),
              Resolution: z.string().optional(),
              Severity: z.string(),
              Status: z.string().optional(),
              PrimaryURL: z.string().optional(),
              CauseMetadata: z.object({ StartLine: z.number().optional(), Resource: z.string().optional() }).optional(),
            }),
          )
          .nullish(),
      }),
    )
    .nullish(),
});

/** Where the code imports the packages in its lockfiles: spar-action's usage.py. */
const usageSchema = z.object({
  /** trivy's package types it looked at: for those, a package not listed is not imported. */
  types: z.array(z.string()),
  packages: z.array(z.object({ type: z.string(), name: z.string(), total: z.number().int(), places: z.array(z.object({ file: z.string().max(1000), line: z.number().int() })).max(20) })),
});

const opengrepSchema = z.object({
  results: z.array(
    z.object({
      check_id: z.string(),
      path: z.string(),
      start: z.object({ line: z.number() }),
      extra: z.object({
        message: z.string(),
        severity: z.string(),
        lines: z.string().optional(),
        metadata: z.object({ cwe: z.union([z.string(), z.array(z.string())]).optional() }).loose().optional(),
      }),
    }),
  ),
});

const gitleaksSchema = z.array(
  z.object({
    RuleID: z.string(),
    Description: z.string().optional(),
    File: z.string(),
    StartLine: z.number().optional(),
    SecretSha256: z.string().regex(/^[0-9a-f]{64}$/),
  }),
);

/** Secrets in git history, each once: spar-action's history.py. */
const historySchema = z.object({
  secrets: z.array(
    z.object({
      RuleID: z.string(),
      Description: z.string().nullish(),
      SecretSha256: z.string().regex(/^[0-9a-f]{64}$/),
      /** The first commit it was in. */
      Commit: z.string().regex(/^[0-9a-f]{40,64}$/),
      Date: z.iso.datetime({ offset: true }).nullable().catch(null),
      Locations: z.array(z.object({ File: z.string(), StartLine: z.number().nullish() })).min(1),
    }),
  ),
});

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

const SEVERITY: Record<string, Severity> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  ERROR: 'high', // opengrep
  MEDIUM: 'medium',
  WARNING: 'medium', // opengrep
  LOW: 'low',
  INFO: 'low', // opengrep
};
export const severity = (s: string): Severity => SEVERITY[s.toUpperCase()] ?? 'info';

/** Unzips the artifact (GitHub serves artifacts as zip files) and parses each report in it. */
export function parseArtifact(zip: Uint8Array): ScanResults {
  let total = 0;
  const files = unzipSync(zip, {
    filter: (f) => {
      total += f.originalSize;
      if (total > MAX_UNZIPPED_BYTES) throw new Error('The results artifact is larger than spar accepts (100 MB).');
      return f.name.endsWith('.json');
    },
  });
  const read = (name: string) => {
    const file = files[name];
    return file ? JSON.parse(Buffer.from(file).toString('utf8')) : undefined;
  };

  const manifestJson = read('manifest.json');
  if (!manifestJson) throw new Error('The results artifact has no manifest.json.');
  const manifest = manifestSchema.parse(manifestJson);

  const completed: string[] = [];
  const failed: Tool[] = [];
  const all: Parsed[] = [];
  let inventory: InventoryPackage[] | undefined;
  let history: NormalizedFinding[] | undefined;
  for (const tool of TOOLS) {
    const report = read(`${tool}.json`);
    if (manifest.tools[tool].status !== 'ok' || report === undefined) {
      failed.push(tool);
      continue;
    }
    completed.push(tool);
    if (tool === 'trivy') {
      // Parsed here once: trivy's report holds both its findings and the package inventory.
      const trivy = trivySchema.parse(report);
      all.push(...trivyFindings(trivy));
      if (trivy.Results?.some((r) => r.Packages)) inventory = inventoryOf(trivy, usageSchema.safeParse(read('usage.json')).data);
    } else {
      all.push(...PARSERS[tool](report));
    }
    if (tool === 'gitleaks') {
      history = historyFindings(() => read('gitleaks-history.json'));
      if (history) completed.push(HISTORY_TOOL);
    }
    if (all.length > MAX_FINDINGS) throw new Error(`The results list more than ${MAX_FINDINGS} findings.`);
  }
  // Without a complete scan of the code nobody looks at history, and that scan's own failure says enough.
  const historyMissed = manifest.history && !history && !failed.includes('gitleaks') ? (manifest.history === 'shallow' ? 'shallow' : 'failed') : undefined;
  return { completed, failed, findings: mergeByFingerprint(all).map(withIssueKey), history, historyMissed, inventory };
}

const withIssueKey = (f: Parsed): NormalizedFinding => ({ ...f, issueKey: issueKeyFor(f) });

/** An extra: whatever is wrong with this report, the scan of the code still counts. */
function historyFindings(read: () => unknown): NormalizedFinding[] | undefined {
  let report: unknown;
  try {
    report = read();
  } catch {
    return undefined;
  }
  const secrets = historySchema.safeParse(report).data?.secrets.slice(0, MAX_HISTORY).map((s) => {
    const locations = s.Locations.slice(0, MAX_LOCATIONS).map((l) => ({ file: l.File, line: l.StartLine ?? null }));
    return { ...secretFinding(s, locations), tool: HISTORY_TOOL, details: { locations, history: { commit: s.Commit, date: s.Date } } };
  });
  return secrets && mergeByFingerprint(secrets).map(withIssueKey);
}

function inventoryOf(report: TrivyReport, usage?: z.infer<typeof usageSchema>): InventoryPackage[] {
  const out: InventoryPackage[] = [];
  const looked = new Set(usage?.types);
  const used = new Map(usage?.packages.map((u) => [`${u.type}\0${u.name}`, { total: u.total, places: u.places }]));
  for (const r of report.Results ?? []) {
    const via = waysIn(r.Packages ?? []);
    for (const p of r.Packages ?? []) {
      if (!r.Type || !p.Version) continue;
      if (p.Relationship === 'root' || p.Relationship === 'workspace') continue; // the project itself, not something it uses
      out.push({ type: r.Type, target: r.Target, name: p.Name, version: p.Version, direct: p.Relationship === 'direct', purl: p.Identifier?.PURL ?? null, licenses: p.Licenses?.length ? p.Licenses : null, dev: p.Dev ?? false, via: (p.ID && via.get(p.ID)) || null, usedIn: looked.has(r.Type) ? (used.get(`${r.Type}\0${p.Name}`) ?? { total: 0, places: [] }) : null });
    }
  }
  if (out.length > MAX_PACKAGES) throw new Error(`The results list more than ${MAX_PACKAGES} packages.`);
  return out;
}

const WAYS = 3;

/**
 * How each package that is not asked for gets in: the shortest paths from up to three different direct
 * dependencies. One walk outwards from all of them, entering no package more than three times.
 */
function waysIn(list: TrivyPackage[]): Map<string, Array<Array<{ name: string; version: string }>>> {
  const byId = new Map(list.flatMap((p) => (p.ID ? [[p.ID, p]] : [])));
  interface Step { pkg: TrivyPackage; root: string; from: Step | null }
  let edge: Step[] = [...byId].filter(([, p]) => p.Relationship === 'direct').map(([id, pkg]) => ({ pkg, root: id, from: null }));
  const reached = new Map<string, Step[]>();
  while (edge.length) {
    const next: Step[] = [];
    for (const step of edge) {
      for (const id of step.pkg.DependsOn ?? []) {
        const pkg = byId.get(id);
        if (!pkg || pkg.Relationship === 'direct') continue;
        const steps = reached.get(id) ?? [];
        if (steps.length >= WAYS || steps.some((s) => s.root === step.root)) continue;
        const entered = { pkg, root: step.root, from: step };
        reached.set(id, [...steps, entered]);
        next.push(entered);
      }
    }
    edge = next;
  }
  const path = (s: Step): Array<{ name: string; version: string }> => [...(s.from ? path(s.from) : []), { name: s.pkg.Name, version: s.pkg.Version ?? '' }];
  return new Map([...reached].map(([id, steps]) => [id, steps.map(path)]));
}

type TrivyPackage = NonNullable<NonNullable<TrivyReport['Results']>[number]['Packages']>[number];
type TrivyReport = z.infer<typeof trivySchema>;

type Parsed = Omit<NormalizedFinding, 'issueKey'>;

function trivyFindings(report: TrivyReport): Parsed[] {
  const out: Parsed[] = [];
  for (const r of report.Results ?? []) {
    const dev = new Set(r.Packages?.filter((p) => p.Dev).map((p) => `${p.Name}\0${p.Version}`));
    for (const v of r.Vulnerabilities ?? []) {
      out.push({
        // The installed version is left out on purpose: upgrading to another vulnerable version is the same problem.
        fingerprint: `dependency:${r.Type ?? ''}:${r.Target}:${v.PkgName}:${v.VulnerabilityID}`,
        kind: 'dependency',
        tool: 'trivy',
        ruleId: v.VulnerabilityID,
        // The vulnerability's own title; the package is shown by its issue (see grouping.ts).
        title: v.Title ?? v.VulnerabilityID,
        severity: severity(v.Severity),
        file: r.Target,
        line: null,
        vulnerabilityId: v.VulnerabilityID,
        details: {
          ecosystem: r.Type ?? null,
          package: v.PkgName,
          installedVersion: v.InstalledVersion ?? null,
          fixedVersion: v.FixedVersion || null,
          url: v.PrimaryURL ?? null,
          ...(dev.has(`${v.PkgName}\0${v.InstalledVersion}`) ? { dev: true } : {}),
        },
      });
    }
    for (const m of r.Misconfigurations ?? []) {
      if (m.Status && m.Status !== 'FAIL') continue;
      out.push({
        fingerprint: `iac:${m.ID}:${r.Target}:${m.CauseMetadata?.Resource ?? ''}:${sha256(m.Message ?? '')}`,
        kind: 'iac',
        tool: 'trivy',
        ruleId: m.ID,
        title: m.Title ?? m.ID,
        severity: severity(m.Severity),
        file: r.Target,
        line: m.CauseMetadata?.StartLine ?? null,
        vulnerabilityId: null,
        details: { message: m.Message ?? null, resolution: m.Resolution ?? null, url: m.PrimaryURL ?? null },
      });
    }
  }
  return out;
}

const PARSERS: Record<Exclude<Tool, 'trivy'>, (report: unknown) => Parsed[]> = {
  opengrep(report) {
    return opengrepSchema.parse(report).results.map((r) => {
      const snippet = r.extra.lines?.trim() ?? '';
      const cwe = r.extra.metadata?.cwe;
      return {
        // Keyed on the matched code, not its line, so the finding survives code moving around the file.
        fingerprint: `code:${r.check_id}:${r.path}:${sha256(snippet.replace(/\s+/g, ' ') || String(r.start.line))}`,
        kind: 'code' as const,
        tool: 'opengrep' as const,
        ruleId: r.check_id,
        title: r.extra.message.split(/(?<=\.)\s/)[0],
        severity: severity(r.extra.severity),
        file: r.path,
        line: r.start.line,
        vulnerabilityId: null,
        details: { message: r.extra.message, cwe: cwe ? [cwe].flat() : [], snippet: snippet.slice(0, 2000) },
      };
    });
  },

  gitleaks(report) {
    return gitleaksSchema.parse(report).map((s) => secretFinding(s, [{ file: s.File, line: s.StartLine ?? null }]));
  },
};

function secretFinding(s: { RuleID: string; Description?: string | null; SecretSha256: string }, locations: Array<{ file: string; line: number | null }>): Parsed {
  return {
    // The same secret in five files is one leak to rotate, so the key is the secret's hash, not its location.
    fingerprint: `secret:${s.RuleID}:${s.SecretSha256}`,
    kind: 'secret',
    tool: 'gitleaks',
    ruleId: s.RuleID,
    title: s.Description ?? `Secret matching ${s.RuleID}`,
    severity: 'high',
    file: locations[0].file,
    line: locations[0].line,
    vulnerabilityId: null,
    details: { locations },
  };
}

/** One finding per fingerprint; repeated secrets keep their locations (up to a limit). */
function mergeByFingerprint(all: Parsed[]): Parsed[] {
  const byFingerprint = new Map<string, Parsed>();
  for (const f of all) {
    const existing = byFingerprint.get(f.fingerprint);
    if (!existing) {
      byFingerprint.set(f.fingerprint, f);
    } else if (f.kind === 'secret') {
      const locations = existing.details.locations as unknown[];
      if (locations.length < MAX_LOCATIONS) locations.push(...(f.details.locations as unknown[]));
    }
  }
  return [...byFingerprint.values()];
}
