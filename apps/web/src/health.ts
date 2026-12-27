import type { AssetSummary, AssetType, SetupStatus } from './api';

/**
 * Whether spar is watching an asset, said the same way everywhere: lists, headers, projects.
 * setup: someone must do something before spar can watch it; waiting: spar has not looked yet, and nobody needs
 * to do anything; watching: fresh; stale: it stopped hearing; problem: it tried and failed; off: left out,
 * because it is archived or someone closed its setup pull request.
 */
export type HealthState = 'setup' | 'waiting' | 'watching' | 'stale' | 'problem' | 'off';

export interface Health {
  state: HealthState;
  /** A few words: "Watching", "Merge its pull request", "No report for 3 days". */
  label: string;
  /** When spar last looked, or what is wrong. */
  detail: string | null;
}

/** What health needs. */
interface Facts {
  type: AssetType;
  lastLookAt: string | null;
  repository: { active: boolean; archived: boolean; setupStatus: SetupStatus; setupPrUrl: string | null; setupError: string | null } | null;
  failedRun?: { note: string | null } | null;
  domain: { verified: boolean; lastError: string | null; incomplete: number } | null;
  host: { reporting: boolean } | null;
}

const DAY = 24 * 60 * 60 * 1000;
/** Repositories are scanned on push and on request, so a quiet one is not stale for a while. */
const STALE_AFTER: Record<AssetType, number> = { repository: 30 * DAY, domain: 2 * DAY, host: 2 * DAY, image: 30 * DAY, cloud_account: 2 * DAY };
const LOOK: Record<AssetType, string> = { repository: 'scanned', domain: 'checked', host: 'reported', image: 'scanned', cloud_account: 'checked' };

export function health(f: Facts, now = Date.now()): Health {
  const r = f.repository;
  if (r && !r.active) {
    if (r.archived) return { state: 'off', label: 'Left out', detail: 'archived on GitHub' };
    if (r.setupError) return { state: 'problem', label: 'Setup needs attention', detail: r.setupError };
    if (r.setupStatus === 'pr_closed') return { state: 'off', label: 'Left out', detail: 'its pull request was closed' };
    return r.setupPrUrl ? { state: 'setup', label: 'Merge its pull request', detail: null } : { state: 'waiting', label: 'Opening a pull request', detail: null };
  }
  if (f.domain && !f.domain.verified) return { state: 'setup', label: 'Verify the domain', detail: 'Add its TXT record' };
  if (f.host && !f.host.reporting) return { state: 'setup', label: 'Install the Server Agent', detail: null };
  if (f.domain?.lastError) return { state: 'problem', label: 'Last check failed', detail: f.domain.lastError };
  if (!f.lastLookAt && f.failedRun) return { state: 'problem', label: 'First scan failed', detail: f.failedRun.note ?? 'The run on GitHub ended without results.' };
  if (!f.lastLookAt) return { state: 'waiting', label: r ? 'Waiting for its first scan' : 'Waiting for its first check', detail: null };
  const age = now - new Date(f.lastLookAt).getTime();
  if (age > STALE_AFTER[f.type]) return { state: 'stale', label: f.host ? 'Server Agent stopped reporting' : 'Stale', detail: `last ${LOOK[f.type]} ${ago(f.lastLookAt)}` };
  const incomplete = f.domain?.incomplete ? `, ${f.domain.incomplete} ${f.domain.incomplete === 1 ? 'check' : 'checks'} incomplete` : '';
  return { state: 'watching', label: 'Watching', detail: `${LOOK[f.type]} ${ago(f.lastLookAt)}${incomplete}` };
}

export const healthOfSummary = (a: AssetSummary) =>
  health({ type: a.type, lastLookAt: a.lastScanAt, repository: a.repository, failedRun: a.failedRun, domain: a.domain, host: a.host });

export function ago(iso: string, now = Date.now()): string {
  const s = Math.max(0, (now - new Date(iso).getTime()) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}
