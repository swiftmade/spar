import type { AssetPage, AssetSummary, AssetType } from './api';

/**
 * Whether spar is watching an asset, said the same way everywhere: lists, headers, projects.
 * setup: something must happen before spar can watch it; watching: fresh; stale: it stopped hearing;
 * problem: it tried and failed.
 */
export type HealthState = 'setup' | 'watching' | 'stale' | 'problem';

export interface Health {
  state: HealthState;
  /** A few words: "Watching", "Merge the setup PR", "No report for 3 days". */
  label: string;
  /** When spar last looked, or what is wrong. */
  detail: string | null;
}

/** What health needs, from either a list row or an asset page. */
interface Facts {
  type: AssetType;
  lastLookAt: string | null;
  repository: { active: boolean; setupPrUrl: string | null; setupError: string | null } | null;
  domain: { verified: boolean; lastError: string | null } | null;
  host: { reporting: boolean } | null;
}

const DAY = 24 * 60 * 60 * 1000;
/** Repositories are scanned on push and on request, so a quiet one is not stale for a while. */
const STALE_AFTER: Record<AssetType, number> = { repository: 30 * DAY, domain: 2 * DAY, host: 2 * DAY, image: 30 * DAY, cloud_account: 2 * DAY };
const LOOK: Record<AssetType, string> = { repository: 'scanned', domain: 'checked', host: 'reported', image: 'scanned', cloud_account: 'checked' };

export function health(f: Facts, now = Date.now()): Health {
  const r = f.repository;
  if (r && !r.active) {
    if (r.setupError) return { state: 'problem', label: 'Setup needs attention', detail: r.setupError };
    return { state: 'setup', label: r.setupPrUrl ? 'Merge the setup PR' : 'Opening the setup PR', detail: null };
  }
  if (f.domain && !f.domain.verified) return { state: 'setup', label: 'Verify the domain', detail: 'Add its TXT record' };
  if (f.host && !f.host.reporting) return { state: 'setup', label: 'Install the Server Agent', detail: null };
  if (f.domain?.lastError) return { state: 'problem', label: 'Last check failed', detail: f.domain.lastError };
  if (!f.lastLookAt) return { state: 'watching', label: 'Watching', detail: `not ${LOOK[f.type]} yet` };
  const age = now - new Date(f.lastLookAt).getTime();
  if (age > STALE_AFTER[f.type]) return { state: 'stale', label: f.host ? 'Server Agent stopped reporting' : 'Stale', detail: `last ${LOOK[f.type]} ${ago(f.lastLookAt)}` };
  return { state: 'watching', label: 'Watching', detail: `${LOOK[f.type]} ${ago(f.lastLookAt)}` };
}

export const healthOfSummary = (a: AssetSummary) =>
  health({ type: a.type, lastLookAt: a.lastScanAt, repository: a.repository, domain: a.domain, host: a.host });

export const healthOfPage = (p: AssetPage) =>
  health({
    type: p.asset.type,
    lastLookAt: p.lastRun?.completedAt ?? p.domain?.lastCheckedAt ?? p.host?.lastReportAt ?? null,
    repository: p.repository,
    domain: p.domain && { verified: !p.domain.record, lastError: p.domain.lastError },
    host: p.host && { reporting: !!p.host.lastReportAt },
  });

export function ago(iso: string, now = Date.now()): string {
  const s = Math.max(0, (now - new Date(iso).getTime()) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}
