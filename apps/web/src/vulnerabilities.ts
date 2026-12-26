import type { Finding } from './api';
import { SEVERITIES } from './primitives';

/** A Linux kernel can have hundreds, all fixed by the same update, so only the first few are worth reading. */
const LISTED = 5;

/** The most urgent of a package's vulnerabilities (the server sorts them), and a line that counts the rest. */
export function shortList(findings: Finding[]): { listed: Finding[]; rest: string | null } {
  const others = findings.slice(LISTED);
  if (others.length === 0) return { listed: findings, rest: null };
  const counts = SEVERITIES.map((s) => [others.filter((f) => f.severity === s).length, s] as const).filter(([n]) => n > 0);
  const exploited = others.filter((f) => f.knownExploited).length;
  return {
    listed: findings.slice(0, LISTED),
    rest: `and ${others.length} more: ${counts.map(([n, s]) => `${n} ${s}`).join(', ')}${exploited ? `; ${exploited} exploited in the wild` : ''}`,
  };
}

/** For a package that no single version fixes completely: how many of its vulnerabilities have a fix. */
export function fixState(findings: Finding[]): string {
  const all = findings.length;
  const fixable = findings.filter((f) => f.details.fixedVersion).length;
  if (all === 1) return 'There is no fixed version yet.';
  if (fixable === 0) return `None of the ${all} has a fixed version yet.`;
  if (fixable === all) return 'All of them have a fixed version, but spar could not work out one that covers them all.';
  return `Updating it to the newest version fixes ${fixable} of the ${all}. The other ${all - fixable} ${all - fixable === 1 ? 'has' : 'have'} no fixed version yet.`;
}
