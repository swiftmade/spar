import type { FindingKind, Severity } from '../db/schema.js';

/**
 * Why spar puts an issue aside without asking: it is real, but not worth someone's time now. Worked out each
 * time issues are read, never stored, so an issue is back the moment its reason is gone. An issue is put
 * aside only when all of its open findings are.
 *
 *   dev       a package only used to build or test, which never ships
 *   test      code or configuration in the tests, or a made-up key there
 *   example   what looks like a key, in documentation or an example file
 *   unlikely  low or medium, and FIRST puts the chance of exploitation in the next 30 days below 1 in 1,000
 *   no-fix    in a server's OS packages, where the distribution has not released a fix
 */
export const AUTO_REASONS = ['dev', 'test', 'example', 'unlikely', 'no-fix'] as const;
export type AutoReason = (typeof AUTO_REASONS)[number];

const UNLIKELY = 0.001;
const TEST_FILE = /(^|\/)(tests?|__tests__|__mocks__|specs?|e2e|cypress|fixtures|testdata)\/|[._-](test|spec)\.\w+$|(^|\/)test_[^/]+\.py$/i;
const EXAMPLE_FILE = /\.(md|mdx|rst|adoc)$|(^|\/)(docs?|examples?)\/|\.(example|sample|dist)$/i;

/**
 * gitleaks rules that go by the shape of the text rather than one provider's format, so most of what they find in
 * documentation is made up. Tests also hold throwaway private keys and Stripe's test-mode keys, which share a rule
 * with live ones. Any other provider's key is shown wherever it is: nobody invents a valid-looking AWS key.
 */
const GUESSED = new Set(['generic-api-key', 'jwt', 'curl-auth-header', 'curl-auth-user']);
const MADE_UP_IN_TESTS = new Set([...GUESSED, 'private-key', 'stripe-access-token']);
/** A secret keeps this many locations. With a full list there may be more, somewhere that matters. */
export const MAX_LOCATIONS = 20;

const filesOf = (f: Pick<Judged, 'file' | 'details'>) => (Array.isArray(f.details.locations) ? (f.details.locations as Array<{ file: string }>).map((l) => l.file) : f.file ? [f.file] : []);

/** Whether a secret is, or once was, somewhere that matters, or may have been: see MAX_LOCATIONS. Stored, as a scan only says where it is now. */
export const seenOutsideTests = (f: Pick<Judged, 'kind' | 'file' | 'details' | 'seenOutsideTests'>): boolean =>
  f.kind === 'secret' && (!!f.seenOutsideTests || filesOf(f).length >= MAX_LOCATIONS || filesOf(f).some((x) => !TEST_FILE.test(x) && !EXAMPLE_FILE.test(x)));

/** One copy in the app is enough to show it, so every place it was ever found has to be a test or an example. */
function secretReason(f: Judged): AutoReason | null {
  const files = filesOf(f);
  if (files.length === 0 || files.length >= MAX_LOCATIONS || !f.ruleId || f.seenOutsideTests) return null;
  if (MADE_UP_IN_TESTS.has(f.ruleId) && files.every((x) => TEST_FILE.test(x))) return 'test';
  return GUESSED.has(f.ruleId) && files.every((x) => TEST_FILE.test(x) || EXAMPLE_FILE.test(x)) ? 'example' : null;
}

export interface Judged {
  ruleId?: string;
  kind: FindingKind;
  severity: Severity;
  file: string | null;
  vulnerabilityId: string | null;
  details: { dev?: unknown; fixedVersion?: unknown; locations?: unknown };
  /** Someone moved it back to Open. */
  keepOpen?: boolean;
  seenOutsideTests?: boolean | null;
}

/** Null: show it. Malware and what attackers already use are never put aside. */
export function autoReason(f: Judged, on: { host: boolean; knownExploited: boolean; epss: number | null }): AutoReason | null {
  if (f.keepOpen || on.knownExploited || f.vulnerabilityId?.startsWith('MAL-')) return null;
  if (f.kind === 'code' || f.kind === 'iac') return f.file && TEST_FILE.test(f.file) ? 'test' : null;
  if (f.kind === 'secret') return secretReason(f);
  if (f.kind !== 'dependency') return null;
  if (f.details.dev === true) return 'dev';
  if (on.host && !f.details.fixedVersion && f.severity !== 'critical') return 'no-fix';
  if (f.severity !== 'critical' && f.severity !== 'high' && on.epss !== null && on.epss < UNLIKELY) return 'unlikely';
  return null;
}

