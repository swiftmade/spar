import { SEVERITIES, type Severity } from '../db/schema.js';

/**
 * How spar presents findings: one issue per thing to do. A vulnerable package is one issue however many
 * CVEs it has (one upgrade fixes them all); every other finding is its own issue. Findings stay stored per
 * CVE, so fixing one still works; each carries its issue key, so grouping and counting need no parsing.
 */

export const SEVERITY_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i])) as Record<Severity, number>;

/** The issue a finding belongs to: its package (in one lockfile, at one version), or the finding itself. */
export const issueKeyFor = (f: { kind: string; file: string | null; fingerprint: string; details: Record<string, unknown> }): string =>
  f.kind === 'dependency' && typeof f.details.package === 'string'
    ? `dependency:${f.file ?? ''}:${f.details.package}:${String(f.details.installedVersion ?? '')}`
    : `single:${f.fingerprint}`;

/** Findings by issue, in the order their issues first appear. */
export const groupIssues = <T extends { issueKey: string }>(items: T[]): T[][] => [...Map.groupBy(items, (f) => f.issueKey).values()];

export const worstSeverity = (items: Array<{ severity: Severity }>): Severity =>
  items.reduce<Severity>((worst, f) => (SEVERITY_RANK[f.severity] < SEVERITY_RANK[worst] ? f.severity : worst), 'info');

/** Issues per severity, each counted once at its worst severity. */
export function countIssues(items: Array<{ issueKey: string; severity: Severity }>): Partial<Record<Severity, number>> {
  const counts: Partial<Record<Severity, number>> = {};
  for (const group of groupIssues(items)) {
    const s = worstSeverity(group);
    counts[s] = (counts[s] ?? 0) + 1;
  }
  return counts;
}

interface IssueMember {
  kind: string;
  title: string;
  severity: Severity;
  details: Record<string, unknown>;
}

/** What the UI and PR comments say about an issue: its worst severity, a headline, and for a package the upgrade. */
export function describeIssue(group: IssueMember[]) {
  const [first] = group;
  const severity = worstSeverity(group);
  const pkg = first.kind === 'dependency' && typeof first.details.package === 'string' ? first.details.package : null;
  if (!pkg) return { severity, title: first.title, package: null, installed: null, upgradeTo: null };
  const installed = (first.details.installedVersion as string | null | undefined) ?? null;
  return {
    severity,
    title: `${pkg}${installed ? ` ${installed}` : ''}: ${group.length === 1 ? withoutPackagePrefix(first.title, pkg, first.details.binaries) : `${group.length} known vulnerabilities`}`,
    package: pkg,
    installed,
    upgradeTo: upgradeTarget(installed, group.map((f) => f.details.fixedVersion as string | null)),
  };
}

/** Compares dotted versions numerically (1.10.0 > 1.9.3), ignoring pre-release suffixes. */
export function compareVersions(a: string, b: string): number {
  const parts = (v: string) => v.replace(/^v/, '').split(/[.+-]/).map((p) => Number.parseInt(p, 10));
  const pa = parts(a);
  const pb = parts(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = Number.isNaN(pa[i]) ? 0 : (pa[i] ?? 0);
    const y = Number.isNaN(pb[i]) ? 0 : (pb[i] ?? 0);
    if (x !== y) return x - y;
  }
  return 0;
}

/** How many leading parts two versions share: 3 for 2.13.4 and 2.13.4.2. */
function sharedParts(a: string, b: string): number {
  const [pa, pb] = [a, b].map((v) => v.replace(/^v/, '').split(/[.+-]/));
  let n = 0;
  while (n < pa.length && pa[n] === pb[n]) n++;
  return n;
}

/** Whether a normal update gets there: the same major version, or below 1.0 the same minor. */
export function isCompatible(installed: string, to: string): boolean {
  const [a, b] = [installed, to].map((v) => v.replace(/^v/, '').split(/[.+-]/));
  return a[0] === b[0] && (a[0] !== '0' || a[1] === b[1]);
}

/**
 * The lowest version that fixes every vulnerability in the group, or null when one has no fix yet.
 * trivy may list several fixed versions for one CVE, one per release line ("2.12.7.1, 2.13.4.2"). Starting
 * from the installed version, each CVE needs its smallest fix at or above the current target; raising the
 * target for one CVE can move it to a release line where another needs a higher fix, so repeat until stable.
 * A target past a CVE's fix on its own line has that fix: 3.3.18 needs nothing more for "3.3.16, 5.1.16".
 */
export function upgradeTarget(installed: string | null, fixedVersions: Array<string | null | undefined>): string | null {
  const lists = fixedVersions.map((listed) =>
    (listed ?? '').split(',').map((v) => v.trim()).filter(Boolean).sort(compareVersions),
  );
  if (lists.length === 0 || lists.some((options) => options.length === 0)) return null;
  // The target only ever rises, to one of finitely many listed versions, so this settles.
  let target = installed ?? '0';
  for (;;) {
    let next = target;
    for (const options of lists) {
      // The smallest fix at or above the target; none means the target is past every fix, so already fixed.
      const fix = options.find((v) => compareVersions(v, target) >= 0);
      const passed = options.findLast((v) => compareVersions(v, target) < 0 && compareVersions(v, installed ?? '0') > 0);
      if (passed && fix && sharedParts(passed, target) > sharedParts(fix, target)) continue;
      if (fix && compareVersions(fix, next) > 0) next = fix;
    }
    if (compareVersions(next, target) === 0) return target;
    target = next;
  }
}

/**
 * An advisory title without the package names it starts with, since the issue title already leads with the
 * package: OS advisories read "dpkg: dpkg: Arbitrary file…" or "shadow-utils: LPE…" for the shadow package.
 */
export function withoutPackagePrefix(title: string, pkg: string, binaries?: unknown): string {
  const names = new Set([pkg, ...(Array.isArray(binaries) ? binaries : [])].map((n) => String(n).toLowerCase()));
  let t = title;
  for (;;) {
    const m = /^([\w.+-]+):\s+/.exec(t);
    if (!m) return t;
    const word = m[1].toLowerCase();
    const rest = t.slice(m[0].length);
    const repeated = rest.toLowerCase().startsWith(`${word}:`);
    if (!names.has(word) && !word.startsWith(`${pkg.toLowerCase()}-`) && !repeated) return t;
    if (!rest.trim()) return t;
    t = rest;
  }
}
