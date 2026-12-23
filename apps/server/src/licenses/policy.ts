import licenseIds from 'spdx-license-ids/index.json' with { type: 'json' };
import deprecatedIds from 'spdx-license-ids/deprecated.json' with { type: 'json' };
import type { LicenseUse } from '../db/schema.js';
import { type Copyleft, judge } from './spdx.js';

/** What a project accepts. `allowed` and `denied` hold SPDX ids or families: "GPL" covers GPL-2.0-only and GPL-3.0-or-later. */
export interface LicensePolicy {
  use: LicenseUse;
  allowed: string[];
  denied: string[];
}

export const DEFAULT_POLICY: LicensePolicy = { use: 'distribution', allowed: [], denied: [] };

export type Verdict = 'denied' | Copyleft;
const RANK: Record<string, number> = { denied: 3, network: 2, distribution: 1 };
export const rankOf = (v: Verdict) => (v ? RANK[v] : 0);

const covers = (entry: string, id: string) => {
  const [e, i] = [entry.toLowerCase(), id.toLowerCase()];
  return i === e || i.startsWith(`${e}-`);
};
/** The entry as SPDX spells it, or null when no license is called that. */
export function knownLicense(entry: string): string | null {
  const ids = [...licenseIds, ...deprecatedIds];
  const exact = ids.find((id) => id.toLowerCase() === entry.toLowerCase());
  return exact ?? ids.find((id) => covers(entry, id))?.slice(0, entry.length) ?? null;
}

/** What a policy says about a package's licenses: denied first, then allowed, then what the license asks for. */
export function verdictOf(licenses: string[], ecosystem: string | null, policy: LicensePolicy): Verdict {
  return judge<Verdict>(licenses, ecosystem, rankOf, null, (id, copyleft) => {
    if (policy.denied.some((e) => covers(e, id))) return 'denied';
    if (policy.allowed.some((e) => covers(e, id)) || policy.use === 'none') return null;
    return copyleft === 'distribution' && policy.use !== 'distribution' ? null : copyleft;
  });
}
