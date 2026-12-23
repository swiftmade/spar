import type { FindingKind, Severity } from '../db/schema.js';

/**
 * Why spar puts an issue aside without asking: it is real, but not worth someone's time now. Worked out each
 * time issues are read, never stored, so an issue is back the moment its reason is gone. An issue is put
 * aside only when all of its open findings are.
 *
 *   dev       a package only used to build or test, which never ships
 *   test      code or configuration in the tests
 *   unlikely  low or medium, and FIRST puts the chance of exploitation in the next 30 days below 1 in 1,000
 *   no-fix    in a server's OS packages, where the distribution has not released a fix
 */
export const AUTO_REASONS = ['dev', 'test', 'unlikely', 'no-fix'] as const;
export type AutoReason = (typeof AUTO_REASONS)[number];

const UNLIKELY = 0.001;
const TEST_FILE = /(^|\/)(tests?|__tests__|__mocks__|specs?|e2e|cypress|fixtures|testdata)\/|[._-](test|spec)\.\w+$|(^|\/)test_[^/]+\.py$/i;

export interface Judged {
  kind: FindingKind;
  severity: Severity;
  file: string | null;
  vulnerabilityId: string | null;
  details: { dev?: unknown; fixedVersion?: unknown };
  /** Someone moved it back to Open. */
  keepOpen?: boolean;
}

/** Null: show it. Leaked secrets, malware and what attackers already use are never put aside. */
export function autoReason(f: Judged, on: { host: boolean; knownExploited: boolean; epss: number | null }): AutoReason | null {
  if (f.keepOpen || on.knownExploited || f.vulnerabilityId?.startsWith('MAL-')) return null;
  if (f.kind === 'code' || f.kind === 'iac') return f.file && TEST_FILE.test(f.file) ? 'test' : null;
  if (f.kind !== 'dependency') return null;
  if (f.details.dev === true) return 'dev';
  if (on.host && !f.details.fixedVersion && f.severity !== 'critical') return 'no-fix';
  if (f.severity !== 'critical' && f.severity !== 'high' && on.epss !== null && on.epss < UNLIKELY) return 'unlikely';
  return null;
}

