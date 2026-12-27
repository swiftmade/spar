import { z } from 'zod';
import type { FindingKind, IncompleteCheck, Severity } from '../db/schema.js';
import type { NormalizedFinding, ScanResults } from '../scans/results.js';

/**
 * Reads spar-scan's output (one JSON event per line, see scanner/report) into findings. Only failed checks
 * become findings. Checks tagged extra-hardening (DNSSEC, CAA, COOP/COEP/CORP) are real but optional, so
 * they stay out of the issue list, as the scanner's catalog intends (scanner/finding/catalog).
 *
 * Each check is its own tool (`spar-scan:<check id>`), completed only when it ended cleanly: a check that
 * errored, was skipped, or emitted something unreadable keeps its open findings open (scanner/scan.go).
 */

export const SCANNER_TOOL = 'spar-scan';

const findingSchema = z.object({
  catalog_id: z.string().min(1).max(200),
  fingerprint: z.string().max(500).optional(),
  outcome: z.enum(['pass', 'fail']),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
  category: z.string().optional(),
  tags: z.array(z.string()).optional(),
  title: z.string().max(1000),
  subtitle: z.string().optional(),
  why_matters: z.string().optional(),
  fix_prompt: z.string().optional(),
  ai_prompt: z.string().optional(),
  evidence: z.record(z.string(), z.unknown()).optional(),
});
const eventSchema = z.object({
  kind: z.string(),
  check_id: z.string().optional(),
  check_name: z.string().optional(),
  skipped: z.boolean().optional(),
  /** Tells a check that got no answer from one that does not apply to the site. Older scanners leave it out. */
  incomplete: z.boolean().optional(),
  skip_reason: z.string().optional(),
  finding: z.unknown().optional(),
  icon: z.unknown().optional(),
});
/** Only what the scanner recognises as an image, by its bytes. */
const iconSchema = z.object({ content_type: z.enum(['image/png', 'image/x-icon', 'image/gif', 'image/jpeg', 'image/webp', 'image/svg+xml']), data: z.base64().max(200_000) });

/** The scan could not look at the site; its findings would say nothing, so none are applied. */
const UNUSABLE = new Set(['scan.blocked', 'scan.unreachable']);

export interface SiteIcon {
  contentType: string;
  data: Buffer;
}

/** The extra-hardening checks. They never become issues, so nobody misses their answer either. */
const OPTIONAL = new Set(['dns.dnssec', 'dns.caa', 'headers.coop', 'headers.coep', 'headers.corp']);

export type ScanOutput = { ok: true; results: ScanResults; icon: SiteIcon | null; incomplete: IncompleteCheck[] } | { ok: false; error: string };

export function parseScanOutput(stdout: string): ScanOutput {
  const findings = new Map<string, NormalizedFinding>();
  const ended = new Set<string>();
  const incomplete = new Set<string>();
  /** Of those, the ones that failed rather than did not apply, and what is known about why. */
  const failed = new Map<string, { name?: string; reason?: string }>();
  let scanEnded = false;
  let icon: SiteIcon | null = null;
  for (const line of stdout.split('\n')) {
    if (!line.trim()) continue;
    let json: unknown;
    try {
      json = JSON.parse(line);
    } catch {
      continue;
    }
    const parsed = eventSchema.safeParse(json);
    if (!parsed.success) continue;
    const e = parsed.data;
    if (e.kind === 'scan.end') scanEnded = true;
    if (e.kind === 'error' && e.check_id) {
      incomplete.add(e.check_id);
      failed.set(e.check_id, {});
    }
    if (e.kind === 'check.end' && e.check_id) {
      (e.skipped ? incomplete : ended).add(e.check_id);
      if (e.incomplete || failed.has(e.check_id)) failed.set(e.check_id, { name: e.check_name, reason: e.skip_reason });
    }
    if (e.kind === 'site.icon') {
      const found = iconSchema.safeParse(e.icon);
      if (found.success) icon = { contentType: found.data.content_type, data: Buffer.from(found.data.data, 'base64') };
    }
    if (e.finding === undefined) continue;
    const valid = findingSchema.safeParse(e.finding);
    if (!valid.success) {
      if (e.check_id) {
        incomplete.add(e.check_id);
        failed.set(e.check_id, {});
      }
      continue;
    }
    const f = valid.data;
    if (UNUSABLE.has(f.catalog_id)) return { ok: false, error: f.subtitle || f.title };
    if (f.outcome !== 'fail' || f.tags?.includes('extra-hardening')) continue;
    const fingerprint = f.fingerprint ? `${f.catalog_id}:${f.fingerprint}` : f.catalog_id;
    findings.set(fingerprint, {
      fingerprint,
      issueKey: `single:${fingerprint}`,
      kind: kindOf(f.catalog_id),
      tool: `${SCANNER_TOOL}:${e.check_id ?? f.catalog_id}`,
      ruleId: f.catalog_id,
      title: f.title,
      // A failed check the catalog rates "info" still asks for action; it ranks lowest.
      severity: (f.severity === 'info' ? 'low' : f.severity) satisfies Severity,
      file: null,
      line: null,
      vulnerabilityId: null,
      details: {
        message: f.subtitle,
        why: f.why_matters,
        fix: f.fix_prompt,
        aiPrompt: f.ai_prompt,
        category: f.category,
        evidence: f.evidence,
      },
    });
  }
  if (!scanEnded) return { ok: false, error: 'The check stopped before it finished.' };
  const tool = (check: string) => `${SCANNER_TOOL}:${check}`;
  return {
    ok: true,
    icon,
    incomplete: [...failed]
      .filter(([check]) => !OPTIONAL.has(check))
      .map(([check, { name, reason }]) => ({ check, name: name || check, reason: (reason || 'the check failed').slice(0, 500) }))
      .sort((a, b) => a.name.localeCompare(b.name)),
    results: {
      completed: [...ended].filter((c) => !incomplete.has(c)).map(tool),
      failed: [...incomplete].map(tool),
      findings: [...findings.values()],
    },
  };
}

function kindOf(catalogId: string): FindingKind {
  if (catalogId.startsWith('dns.') || catalogId === 'exposure.subdomain-takeover') return 'dns';
  if (/^transport\.(https|hsts|tls-|cert-)/.test(catalogId)) return 'tls';
  return 'web';
}
