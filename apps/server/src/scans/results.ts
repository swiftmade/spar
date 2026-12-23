import { createHash } from 'node:crypto';
import { unzipSync } from 'fflate';
import { z } from 'zod';
import type { FindingKind, Severity } from '../db/schema.js';
import { issueKeyFor } from './grouping.js';

/**
 * Reads the `spar-results` artifact that swiftmade/spar-action leaves on each run, and turns the scanners'
 * own JSON reports into findings with stable fingerprints. The artifact comes from CI, so everything in it
 * is validated, and limits are enforced, before spar uses it.
 */

export const TOOLS = ['trivy', 'opengrep', 'gitleaks'] as const;
export type Tool = (typeof TOOLS)[number];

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
  purl?: string | null;
  licenses?: string[] | null;
}

const MAX_PACKAGES = 100_000;

const MAX_UNZIPPED_BYTES = 100 * 1024 * 1024;
const MAX_FINDINGS = 20_000;
const MAX_LOCATIONS = 20;

const toolStatus = z.object({ version: z.string(), status: z.enum(['ok', 'failed']) });
const manifestSchema = z.object({
  schema: z.literal(1),
  tools: z.object({ trivy: toolStatus, opengrep: toolStatus, gitleaks: toolStatus }),
});

const trivySchema = z.object({
  Results: z
    .array(
      z.object({
        Target: z.string(),
        Type: z.string().optional(),
        Packages: z
          .array(z.object({ Name: z.string().max(500), Version: z.string().max(200).optional(), Relationship: z.string().optional(), Identifier: z.object({ PURL: z.string().max(1000).optional() }).optional(), Licenses: z.array(z.string().max(500)).max(50).nullish() }))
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

  const completed: Tool[] = [];
  const failed: Tool[] = [];
  const all: Parsed[] = [];
  let inventory: InventoryPackage[] | undefined;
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
      if (trivy.Results?.some((r) => r.Packages)) inventory = inventoryOf(trivy);
    } else {
      all.push(...PARSERS[tool](report));
    }
    if (all.length > MAX_FINDINGS) throw new Error(`The results list more than ${MAX_FINDINGS} findings.`);
  }
  return { completed, failed, findings: mergeByFingerprint(all).map((f) => ({ ...f, issueKey: issueKeyFor(f) })), inventory };
}

function inventoryOf(report: TrivyReport): InventoryPackage[] {
  const out: InventoryPackage[] = [];
  for (const r of report.Results ?? []) {
    for (const p of r.Packages ?? []) {
      if (!r.Type || !p.Version) continue;
      if (p.Relationship === 'root' || p.Relationship === 'workspace') continue; // the project itself, not something it uses
      out.push({ type: r.Type, target: r.Target, name: p.Name, version: p.Version, direct: p.Relationship === 'direct', purl: p.Identifier?.PURL ?? null, licenses: p.Licenses?.length ? p.Licenses : null });
    }
  }
  if (out.length > MAX_PACKAGES) throw new Error(`The results list more than ${MAX_PACKAGES} packages.`);
  return out;
}

type TrivyReport = z.infer<typeof trivySchema>;

type Parsed = Omit<NormalizedFinding, 'issueKey'>;

function trivyFindings(report: TrivyReport): Parsed[] {
  const out: Parsed[] = [];
  for (const r of report.Results ?? []) {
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
    return gitleaksSchema.parse(report).map((s) => ({
      // The same secret in five files is one leak to rotate, so the key is the secret's hash, not its location.
      fingerprint: `secret:${s.RuleID}:${s.SecretSha256}`,
      kind: 'secret' as const,
      tool: 'gitleaks' as const,
      ruleId: s.RuleID,
      title: s.Description ?? `Secret matching ${s.RuleID}`,
      severity: 'high' as const,
      file: s.File,
      line: s.StartLine ?? null,
      vulnerabilityId: null,
      details: { locations: [{ file: s.File, line: s.StartLine ?? null }] },
    }));
  },
};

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
