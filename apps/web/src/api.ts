export type SetupStatus = 'pending' | 'pr_open' | 'installed' | 'pr_closed';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type SeverityCounts = Partial<Record<Severity, number>>;
export type FindingStatus = 'open' | 'fixed' | 'ignored';
/** What a list shows. auto: open, but put aside by spar; `open` leaves those out. */
export type IssueView = FindingStatus | 'auto';
/** Why spar puts an issue aside by itself (server: auto-ignore.ts). */
export type AutoReason = 'dev' | 'test' | 'example' | 'unlikely' | 'no-fix';
export type AutoIgnored = Partial<Record<AutoReason, number>>;
/** Why a vulnerability does not affect us, in CycloneDX's terms; in ours in JUSTIFICATION_LABEL (issues.tsx). */
export type Justification =
  | 'code_not_present'
  | 'code_not_reachable'
  | 'requires_configuration'
  | 'requires_dependency'
  | 'requires_environment'
  | 'protected_by_compiler'
  | 'protected_at_runtime'
  | 'protected_at_perimeter'
  | 'protected_by_mitigating_control';
export type AssetType = 'repository' | 'domain' | 'host' | 'image' | 'cloud_account';

export interface Session {
  setupRequired: boolean;
  setupTokenConfigured?: boolean;
  user: { email: string } | null;
}

/** A repository's setup state, as the GitHub settings show it. */
export interface Repo {
  id: number;
  assetId: number;
  fullName: string;
  private: boolean;
  setupStatus: SetupStatus;
  /** spar's workflow is on the default branch, so it scans; stays true while an update to it is proposed. */
  active: boolean;
  setupPrUrl: string | null;
  setupError: string | null;
}

/** An asset as the dashboard lists it. */
export interface AssetSummary {
  id: number;
  type: AssetType;
  name: string;
  /** Domains: their favicon's version; null without one. */
  icon: string | null;
  /** Vulnerabilities someone said do not affect it: what its VEX has to say. */
  notAffected: number;
  openIssues: SeverityCounts;
  lastScanAt: string | null;
  repository: (Pick<Repo, 'setupStatus' | 'setupPrUrl' | 'setupError' | 'active'> & { archived: boolean }) | null;
  /** Never scanned, and the last try failed. */
  /** note: null when the run ended without results. */
  failedRun: { url: string; note: string | null } | null;
  domain: { verified: boolean; lastError: string | null } | null;
  host: { reporting: boolean; stale: boolean } | null;
}

export interface ProjectSummary {
  id: number;
  name: string;
  licenses: LicenseRules;
  openIssues: SeverityCounts;
  /** Has an open issue that is exploited in the wild. */
  exploited: boolean;
  assets: AssetSummary[];
}

export interface ProjectsPage {
  total: SeverityCounts;
  projects: ProjectSummary[];
  unassigned: { openIssues: SeverityCounts; exploited: boolean; assets: AssetSummary[] };
}

export interface Finding {
  id: number;
  /** dependency, license, code, secret, iac: from repository scans. web, tls, dns: from checking a domain. */
  kind: 'dependency' | 'license' | 'code' | 'secret' | 'iac' | 'web' | 'tls' | 'dns' | 'host';
  tool: string;
  ruleId: string;
  title: string;
  severity: Severity;
  file: string | null;
  line: number | null;
  details: {
    message?: string;
    package?: string;
    installedVersion?: string | null;
    fixedVersion?: string | null;
    url?: string | null;
    resolution?: string | null;
    cwe?: string[];
    snippet?: string;
    locations?: Array<{ file: string; line: number | null }>;
    /** Secrets that are in git history but not in the code: the first commit with it. */
    history?: { commit: string; date: string | null };
    /** Dependencies matched against OSV: the advisories merged into this finding, and a note when none rated it. */
    advisories?: string[];
    severityNote?: string;
    /** Pentests: the address it was found at. */
    foundAt?: string;
    /** Domain checks: why it matters, how to fix it, and a prompt for a coding agent. */
    why?: string;
    fix?: string;
    aiPrompt?: string;
  };
  status: FindingStatus;
  vulnerabilityId: string | null;
  /** Someone moved it back to Open, against spar’s reasons to put it aside. */
  keepOpen: boolean;
  /** On an open finding: what was said about the package's previous version. */
  ignoredReason: string | null;
  /** Ignored until then; on an open finding, that day has come. */
  ignoredUntil: string | null;
  /** Ignored with a rule that also covers later ones like it. */
  ignoreRuleId: number | null;
  /** The rule ignored it when it was found; on an open finding, until it was exploited in the wild. */
  autoIgnored: boolean;
  /** Set when it was marked as not affecting us. */
  justification: Justification | null;
  firstSeenAt: string;
  fixedAt: string | null;
  /** Someone said it is fixed; the next scan confirms it or reopens it. Stays on a secret, which no scan can confirm. */
  markedFixedAt: string | null;
  /** How it was fixed, from whoever marked it so. */
  fixedNote: string | null;
  /** Open again after having been fixed, or marked so. */
  reopenedAt: string | null;
  /** Secrets: when a scan first saw it gone from the code, or found it only in git history. It still works until someone rotates it. */
  goneAt: string | null;
  knownExploited: boolean;
  epss: number | null;
}

/** One thing to do: a vulnerable package with all its CVEs, or a single finding, on one asset. */
export interface Issue {
  key: string;
  asset: { id: number; name: string; type: AssetType };
  projects: Array<{ id: number; name: string }>;
  /** Set when spar put it aside. */
  autoReason: AutoReason | null;
  /** Appeared in the last week, and not merely with its asset's first scan. */
  isNew: boolean;
  kind: Finding['kind'];
  severity: Severity;
  title: string;
  file: string | null;
  line: number | null;
  /** Why spar attributes this to a particular app on a shared asset. */
  attribution: string | null;
  knownExploited: boolean;
  epss: number | null;
  upgradeTo: string | null;
  findings: Finding[];
}

/** How far ignoring reaches: what is there now, or later ones like it too, in the same file or the whole asset. */
export type IgnoreScope = 'issue' | 'file' | 'asset';
export interface Ignore {
  reason: string;
  scope: IgnoreScope;
  /** Bring it back after so many days; for good without. */
  days?: number;
}

/** Which licenses are a problem in a project (server: licenses/policy.ts). */
export interface LicenseRules {
  use: 'network' | 'distribution' | 'none';
  allowed: string[];
  denied: string[];
}

/** A GitHub release and whether spar kept its SBOM (server: db/schema.ts). */
export interface Release {
  id: number;
  tag: string;
  publishedAt: string;
  status: 'listed' | 'pending' | 'scanning' | 'ready' | 'failed';
  note: string | null;
}

/** One thing to do that clears issues on any number of assets: an upgrade, a setting, a key to rotate. */
export interface Fix {
  key: string;
  title: string;
  severity: Severity;
  knownExploited: boolean;
  assets: Issue['asset'][];
  projects: Array<{ id: number; name: string }>;
  /** The issues it clears, as `${asset.id}:${issue.key}`. */
  issues: string[];
  /** For the updates of one lockfile: which, and what to run if one command does it. */
  file: string | null;
  command: string | null;
}

export interface Overview {
  /** Fixes for critical issues and those exploited in the wild: how many, and the first few. */
  urgent: { count: number; fixes: Array<Omit<Fix, 'issues'> & { issueCount: number }> };
  open: number;
  severities: SeverityCounts;
  autoIgnored: AutoIgnored;
  week: { new: number; fixed: number };
  alerts: { configured: boolean; declined: boolean; lastError: string | null };
}

export interface AssetPage {
  asset: { id: number; type: AssetType; name: string; projects: Array<{ id: number; name: string }> };
  repository: { id: number; fullName: string; defaultBranch: string; setupStatus: SetupStatus; setupPrUrl: string | null; setupError: string | null; active: boolean } | null;
  domain: {
    hostname: string;
    verified: boolean;
    /** The TXT record to add; null once verified. */
    record: { name: string; value: string } | null;
    lastCheckedAt: string | null;
    lastError: string | null;
  } | null;
  host: {
    lastReportAt: string | null;
    agentVersion: string | null;
    facts: HostFacts | null;
    maintenance: MaintenanceWindow | null;
    /** The team's time zone, which the window is in. */
    timeZone: string;
  } | null;
  lastRun: { id: number; status: string; note: string | null; htmlUrl: string; completedAt: string } | null;
  /** A scan or check is waiting or running. */
  scanning: boolean;
  pullRequests: Array<{ number: number; url: string; newCount: number; fixedCount: number; updatedAt: string }>;
  intelError: string | null;
  /** Set while the weekly look for secrets in git history does not work: the checkout is not in full, or it went wrong. */
  historyMissed: { reason: 'shallow' | 'failed'; since: string } | null;
  issues: Issue[];
  autoIgnored: AutoIgnored;
  standing: Standing;
}

/** Where every issue of a project or asset stands, each counted once: open ones by severity. */
export interface Standing {
  open: SeverityCounts;
  ignored: number;
  autoIgnored: number;
  fixed: number;
}

export interface Explained {
  explanation: { headline: string; what: string; affected: string; fix: string } | null;
  /** The advisory's own text, as markdown. */
  advisory: string | null;
  missing: 'key' | 'advisory' | 'failed' | null;
  error?: string;
}

/** How a package gets into a repository, and where the code imports it or what brings it in. */
export interface Usage {
  direct: boolean;
  dev: boolean;
  via: Array<Array<{ name: string; version: string }>>;
  /** By package name; missing where spar did not look. */
  usedIn: Record<string, { total: number; places: Array<{ file: string; line: number }> }>;
  /** Where the files are on GitHub. */
  source: string | null;
}

export interface OpenSourcePackage {
  name: string;
  version: string;
  license: string;
  url: string;
  /** The license in full, when the package comes with it. */
  text: string | null;
}

export type PentestStatus = 'queued' | 'running' | 'done' | 'stopped' | 'failed';

export interface PentestResult {
  key: string;
  template: string;
  title: string;
  severity: Severity;
  at: string;
  found: string[];
  description: string | null;
  impact: string | null;
  fix: string | null;
  references: string[];
  cves: string[];
  cwes: string[];
  cvss: number | null;
  /** The request as a curl command. */
  request: string | null;
}

export interface Pentest {
  id: number;
  assetId: number;
  hostname: string;
  status: PentestStatus;
  error: string | null;
  startedBy: string;
  requestedAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  percent: number;
  requests: number;
  /** How many tests it ran; null until it knows. */
  templates: number | null;
  templatesVersion: string | null;
  results: PentestResult[] | null;
}

/** A package in one of a repository's lockfiles. */
export interface Package {
  id: number;
  /** trivy's package type: npm, pip, gomod… */
  type: string;
  /** The lockfile or manifest it is in. */
  target: string;
  name: string;
  version: string;
  direct: boolean;
  /** Only used to build or test: not in the SBOM. */
  dev: boolean;
  /** Null: not known. */
  licenses: string[] | null;
  /** What the license can ask of your own code: when used over a network (AGPL), or when distributed (GPL). */
  copyleft: 'network' | 'distribution' | null;
}

export interface MaintenanceWindow {
  /** 0 = Sunday. */
  days: number[];
  start: string;
  durationMinutes: number;
}

/** The latest report from a host's spar-agent (see spar-agent's internal/report). */
export interface HostFacts {
  collectedAt: string;
  host: {
    hostname: string;
    os: { id: string; versionId: string; prettyName: string };
    arch: string;
    kernelRunning: string;
    uptimeSeconds: number;
    rebootRequired: boolean | null;
  };
  listeners: Array<{ proto: string; address: string; port: number; process?: string; user?: string; container?: string }>;
  runtimes: Array<{ name: string; version: string; path: string; users: string[] }>;
  firewall: { tool: string; active: boolean; defaultDeny: boolean | null } | null;
  docker: { version: string; containers: Array<{ name: string; image: string }> } | null;
  updates: { manager: string; pending: number; security: number } | null;
  packages: { scanner: string; version: string; vulnerable: number } | null;
  sites: Array<{ server: string; names: string[] }>;
  /** Absent from agents before v0.2.0, which cannot reboot. */
  maintenance?: {
    allowed: boolean;
    windowInstalled: boolean;
    held: boolean;
    lastReboot?: { at: string; kernelBefore: string; kernelAfter: string; rebooted: boolean; ok: boolean; problem?: string };
  } | null;
  errors: Record<string, string>;
}

export interface GitHubStatus {
  webhooks: boolean;
  app: { name: string; htmlUrl: string; installUrl: string; credentialsReadable: boolean } | null;
  installations: Array<{
    id: number;
    account: string;
    suspended: boolean;
    settingsUrl: string;
    repositories: Repo[];
  }>;
}

export interface AlertsStatus {
  configured: boolean;
  /** Only the webhook's host: its path is the secret part. */
  host: string | null;
  lastError: string | null;
}

export interface ClaudeKeyStatus {
  configured: boolean;
  last4: string | null;
}

export const SESSION_ENDED = 'spar:session-ended';

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    // Always JSON, even with no body: the server rejects state-changing requests that are not (CSRF guard).
    headers: method === 'GET' ? {} : { 'content-type': 'application/json' },
    body: method === 'GET' ? undefined : JSON.stringify(body ?? {}),
  });
  // The session ended (expired, or logged out elsewhere): the app listens for this and shows the login form.
  if (res.status === 401 && path !== '/api/login') window.dispatchEvent(new Event(SESSION_ENDED));
  if (!res.ok) {
    const data = (await res.json().catch(() => ({}))) as { message?: string | string[] };
    const message = Array.isArray(data.message) ? data.message.join('\n') : (data.message ?? res.statusText);
    throw new Error(message);
  }
  // 202 and 204 replies have no body.
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

/** A project, the assets in none, or every asset (the issue queue). */
export type ProjectRef = number | 'unassigned' | 'all';

export const api = {
  session: () => call<Session>('GET', '/api/session'),
  setup: (body: { token: string; email: string; password: string }) => call('POST', '/api/setup', body),
  login: (body: { email: string; password: string }) => call('POST', '/api/login', body),
  logout: () => call('POST', '/api/logout'),

  projects: () => call<ProjectsPage>('GET', '/api/projects'),
  createProject: (name: string, assetIds: number[] = []) => call<{ id: number; name: string }>('POST', '/api/projects', { name, assetIds }),
  renameProject: (id: number, name: string) => call('PATCH', `/api/projects/${id}`, { name }),
  setLicenses: (id: number, rules: LicenseRules) => call('PUT', `/api/projects/${id}/licenses`, rules),
  deleteProject: (id: number) => call('DELETE', `/api/projects/${id}`),
  addAssetsToProject: (projectId: number, assetIds: number[]) => call('POST', `/api/projects/${projectId}/assets`, { assetIds }),
  removeFromProject: (projectId: number, assetId: number) => call('DELETE', `/api/projects/${projectId}/assets/${assetId}`),
  openSource: () => call<OpenSourcePackage[]>('GET', '/api/open-source'),
  pentests: () => call<{ pentests: Array<Omit<Pentest, 'results'> & { counts: SeverityCounts }>; domains: Array<{ assetId: number; hostname: string }> }>('GET', '/api/pentests'),
  pentest: (id: number) => call<Pentest>('GET', `/api/pentests/${id}`),
  startPentest: (assetId: number) => call<{ id: number }>('POST', '/api/pentests', { assetId }),
  stopPentest: (id: number) => call<void>('POST', `/api/pentests/${id}/stop`, {}),
  /** What a vulnerability means. Slow the first time: Claude writes it then. */
  explain: (findingId: number) => call<Explained>('POST', `/api/findings/${findingId}/explain`, {}),
  usage: (assetId: number, name: string, version: string, file: string) => call<Usage | null>('GET', `/api/assets/${assetId}/usage?${new URLSearchParams({ package: name, version, file })}`),
  projectIssues: (project: ProjectRef, status: IssueView) =>
    call<{ project: { id: number; name: string } | null; issues: Issue[]; fixes: Fix[]; autoIgnored: AutoIgnored; standing: Standing }>('GET', `/api/projects/${project}/issues?status=${status}`),
  overview: () => call<Overview>('GET', '/api/overview'),

  asset: (id: number, status: IssueView) => call<AssetPage>('GET', `/api/assets/${id}?status=${status}`),
  packages: (assetId: number) => call<Package[]>('GET', `/api/assets/${assetId}/packages`),
  scanAsset: (id: number) => call('POST', `/api/assets/${id}/scan`),
  /** Acts on a whole issue: every finding in it (a package's CVEs share one decision). */
  releases: (assetId: number) => call<Release[]>('GET', `/api/assets/${assetId}/releases`),
  scanRelease: (assetId: number, id: number) => call('POST', `/api/assets/${assetId}/releases/${id}/scan`),
  /** One decision about many issues, on any assets. */
  decide: (issues: Array<{ assetId: number; key: string }>, decision: ({ action: 'ignore' } & Ignore) | { action: 'fixed'; note?: string } | { action: 'reopen'; findings?: number[] } | { action: 'keep'; keep: boolean }) => call<{ changed: number }>('POST', '/api/issues', { issues, ...decision }),
  /** The vulnerabilities given do not affect us, and why: goes in the VEX. */
  notAffected: (assetId: number, key: string, body: { reason: string; justification: Justification; findings: number[] }) => call('POST', `/api/assets/${assetId}/issues/ignore`, { key, ...body }),

  addDomain: (hostname: string, projectId?: number) => call<{ id: number }>('POST', '/api/domains', { hostname, projectId }),
  verifyDomain: (assetId: number) => call<{ verified: boolean; found: string[] }>('POST', `/api/domains/${assetId}/verify`),
  removeDomain: (assetId: number) => call('DELETE', `/api/domains/${assetId}`),

  addHost: (name: string, projectId?: number) => call<{ id: number; key: string; server: string }>('POST', '/api/hosts', { name, projectId }),
  rotateHostKey: (assetId: number) => call<{ key: string; server: string }>('POST', `/api/hosts/${assetId}/key`),
  removeHost: (assetId: number) => call('DELETE', `/api/hosts/${assetId}`),
  setMaintenance: (assetId: number, window: MaintenanceWindow) => call('PUT', `/api/hosts/${assetId}/maintenance`, window),
  clearMaintenance: (assetId: number) => call('DELETE', `/api/hosts/${assetId}/maintenance`),

  github: () => call<GitHubStatus>('GET', '/api/github'),
  manifest: (org?: string) =>
    call<{ action: string; manifest: string }>('GET', `/api/github/manifest${org ? `?org=${encodeURIComponent(org)}` : ''}`),
  sync: () => call('POST', '/api/github/sync'),
  retrySetup: (repoId: number) => call('POST', `/api/github/repositories/${repoId}/setup`),
  disconnect: () => call('DELETE', '/api/github/app'),

  settings: () => call<{ claudeKey: ClaudeKeyStatus; alerts: AlertsStatus }>('GET', '/api/settings'),
  setAlertWebhook: (url: string) => call('PUT', '/api/settings/alert-webhook', { url }),
  declineAlerts: () => call('POST', '/api/settings/alert-webhook/decline'),
  removeAlertWebhook: () => call('DELETE', '/api/settings/alert-webhook'),
  testAlertWebhook: () => call('POST', '/api/settings/alert-webhook/test'),
  setClaudeKey: (key: string) => call<{ claudeKey: ClaudeKeyStatus }>('PUT', '/api/settings/claude-key', { key }),
  removeClaudeKey: () => call('DELETE', '/api/settings/claude-key'),
};
