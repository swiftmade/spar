import { sql } from 'drizzle-orm';
import { blob, index, integer, primaryKey, real, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core';

const createdAt = () =>
  integer('created_at', { mode: 'timestamp' })
    .notNull()
    .default(sql`(unixepoch())`);

export const users = sqliteTable('users', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  email: text('email').notNull().unique(),
  passwordHash: text('password_hash').notNull(),
  createdAt: createdAt(),
});

export const sessions = sqliteTable('sessions', {
  /** SHA-256 of the cookie value, so a leaked database does not leak live sessions. */
  id: text('id').primaryKey(),
  userId: integer('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  expiresAt: integer('expires_at', { mode: 'timestamp' }).notNull(),
});

/** Key/value settings. Secret values are stored encrypted (see SecretBox). */
export const settings = sqliteTable('settings', {
  key: text('key').primaryKey(),
  value: text('value').notNull(),
});

/** The GitHub App created through the manifest flow. One per spar instance. */
export const githubApp = sqliteTable('github_app', {
  id: integer('id').primaryKey(),
  slug: text('slug').notNull(),
  name: text('name').notNull(),
  htmlUrl: text('html_url').notNull(),
  ownerLogin: text('owner_login').notNull(),
  clientId: text('client_id').notNull(),
  clientSecret: text('client_secret').notNull(),
  webhookSecret: text('webhook_secret'),
  privateKey: text('private_key').notNull(),
  createdAt: createdAt(),
});

export const installations = sqliteTable('installations', {
  id: integer('id').primaryKey(),
  accountLogin: text('account_login').notNull(),
  accountType: text('account_type').notNull(),
  repositorySelection: text('repository_selection').notNull(),
  suspended: integer('suspended', { mode: 'boolean' }).notNull().default(false),
  createdAt: createdAt(),
});

/**
 * pending: spar should open a setup PR (retried every sync until it works; setupError says why it has not).
 * pr_open / pr_closed: the setup PR is waiting, or was declined. installed: the workflow is on the default branch.
 */
const SETUP_STATUSES = ['pending', 'pr_open', 'installed', 'pr_closed'] as const;
export type SetupStatus = (typeof SETUP_STATUSES)[number];

/**
 * Something spar watches. Every finding belongs to an asset; each type keeps its own details in its own table
 * (repositories today; domains and hosts next) and is connected and scanned its own way.
 */
export const ASSET_TYPES = ['repository', 'domain', 'host', 'image', 'cloud_account'] as const;
export type AssetType = (typeof ASSET_TYPES)[number];
export const assets = sqliteTable('assets', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  type: text('type', { enum: ASSET_TYPES }).notNull(),
  name: text('name').notNull(),
  /** Set while the weekly look for secrets in its git history does not work: why, and since when. */
  historyMissed: text('history_missed', { mode: 'json' }).$type<HistoryMissed>(),
  createdAt: createdAt(),
});

export interface HistoryMissed {
  /** The checkout was not in full, or it went wrong. */
  reason: 'shallow' | 'failed';
  since: string;
}

/** What a team cares about: a product or service, and the assets behind it. */
/** How people get a project's software: over a network, as a copy (which covers the first too), or none of it matters. */
export const LICENSE_USES = ['network', 'distribution', 'none'] as const;
export type LicenseUse = (typeof LICENSE_USES)[number];
export const projects = sqliteTable('projects', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  name: text('name').notNull().unique(),
  /** Which license obligations matter to it, and licenses it decided on (licenses/policy.ts). */
  licenseUse: text('license_use', { enum: LICENSE_USES }).notNull().default('distribution'),
  licensesAllowed: text('licenses_allowed', { mode: 'json' }).$type<string[]>().notNull().default([]),
  licensesDenied: text('licenses_denied', { mode: 'json' }).$type<string[]>().notNull().default([]),
  createdAt: createdAt(),
});

/** Which projects an asset belongs to. Many-to-many: one VPS can host several projects. No row: "Unassigned". */
export const assetProjects = sqliteTable(
  'asset_projects',
  {
    assetId: integer('asset_id')
      .notNull()
      .references(() => assets.id, { onDelete: 'cascade' }),
    projectId: integer('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
  },
  (t) => [primaryKey({ columns: [t.assetId, t.projectId] }), index('asset_projects_project').on(t.projectId)],
);

/**
 * How assets relate: a host serves a domain, a host runs an image, an image is built from a repository.
 * Discovered links are suggestions until someone confirms them.
 */
export const LINK_RELATIONS = ['serves', 'runs', 'built_from'] as const;
export const assetLinks = sqliteTable(
  'asset_links',
  {
    fromAssetId: integer('from_asset_id')
      .notNull()
      .references(() => assets.id, { onDelete: 'cascade' }),
    toAssetId: integer('to_asset_id')
      .notNull()
      .references(() => assets.id, { onDelete: 'cascade' }),
    relation: text('relation', { enum: LINK_RELATIONS }).notNull(),
    confirmed: integer('confirmed', { mode: 'boolean' }).notNull().default(false),
    /** Why spar thinks so, e.g. "certificate /etc/letsencrypt/live/shop.acme.com". */
    evidence: text('evidence'),
    createdAt: createdAt(),
  },
  (t) => [primaryKey({ columns: [t.fromAssetId, t.toAssetId, t.relation] }), index('asset_links_to').on(t.toAssetId)],
);

/**
 * A domain checked from outside (headers, TLS, DNS). spar only checks a domain after its owner proves control
 * with a TXT record, so spar is never pointed at someone else's site.
 */
export const domains = sqliteTable('domains', {
  assetId: integer('asset_id')
    .primaryKey()
    .references(() => assets.id, { onDelete: 'cascade' }),
  hostname: text('hostname').notNull().unique(),
  verificationToken: text('verification_token').notNull(),
  verifiedAt: integer('verified_at', { mode: 'timestamp' }),
  lastCheckedAt: integer('last_checked_at', { mode: 'timestamp' }),
  /** Why the last check could not complete (unreachable, timed out), if it could not. */
  lastError: text('last_error'),
});

/** A domain's favicon, as its last check found it. In a table of its own, so lists of domains never load the images. */
export const domainIcons = sqliteTable('domain_icons', {
  assetId: integer('asset_id')
    .primaryKey()
    .references(() => assets.id, { onDelete: 'cascade' }),
  contentType: text('content_type').notNull(),
  data: blob('data', { mode: 'buffer' }).notNull(),
  /** Of the data: goes in the URL, so browsers keep an icon until it changes. */
  hash: text('hash').notNull(),
});

/**
 * A server that runs spar-agent. The agent proves itself with a key spar shows once; only its hash is kept.
 * `facts` is the latest report without its package list (those become findings).
 */
export const hosts = sqliteTable('hosts', {
  assetId: integer('asset_id')
    .primaryKey()
    .references(() => assets.id, { onDelete: 'cascade' }),
  keyHash: text('key_hash').notNull().unique(),
  lastReportAt: integer('last_report_at', { mode: 'timestamp' }),
  agentVersion: text('agent_version'),
  facts: text('facts', { mode: 'json' }).$type<Record<string, unknown>>(),
  /**
   * When the agent may reboot this host for a pending kernel update, in the team's time zone. It only acts
   * if the host's own config allows reboots too (spar-agent's allowReboot).
   */
  maintenance: text('maintenance', { mode: 'json' }).$type<MaintenanceWindow>(),
});

export interface MaintenanceWindow {
  /** Weekdays, 0 = Sunday. */
  days: number[];
  /** "03:00", local to SPAR_TIMEZONE. */
  start: string;
  durationMinutes: number;
}

export const repositories = sqliteTable('repositories', {
  id: integer('id').primaryKey(),
  /** The repository's asset. Deleting the repository deletes the asset too (a trigger, see migrations). */
  assetId: integer('asset_id')
    .notNull()
    .unique()
    .references(() => assets.id, { onDelete: 'cascade' }),
  installationId: integer('installation_id')
    .notNull()
    .references(() => installations.id, { onDelete: 'cascade' }),
  fullName: text('full_name').notNull(),
  defaultBranch: text('default_branch').notNull(),
  private: integer('private', { mode: 'boolean' }).notNull(),
  archived: integer('archived', { mode: 'boolean' }).notNull(),
  setupStatus: text('setup_status', { enum: SETUP_STATUSES }).notNull().default('pending'),
  setupPrNumber: integer('setup_pr_number'),
  setupPrUrl: text('setup_pr_url'),
  setupError: text('setup_error'),
  /** Hash of the workflow spar proposed in the open setup PR. */
  setupPrWorkflowHash: text('setup_pr_workflow_hash'),
  /** Hash of the workflow on the default branch, as spar wrote it. When spar's own differs, it proposes an update. */
  workflowHash: text('workflow_hash'),
  /**
   * spar's workflow is on the default branch, so scans run and are collected. Stays true while an update to
   * the workflow is proposed (setupStatus pending, pr_open or pr_closed): the current one keeps scanning.
   */
  active: integer('active', { mode: 'boolean' }).notNull().default(false),
  /** When spar first listed its releases: those published later are scanned without asking. */
  releasesSince: integer('releases_since', { mode: 'timestamp' }),
  createdAt: createdAt(),
});

/**
 * One run of spar's workflow, collected from GitHub. M2 applies findings only from default-branch runs;
 * other runs (pull requests) are recorded and skipped.
 */
/** Events of runs that say nothing about the default branch. `release` is spar's own: a manual run on a release's tag. */
export const OTHER_EVENTS = ['pull_request', 'release'];
export const RUN_STATUSES = ['ingested', 'skipped', 'no_results', 'failed'] as const;
export const scanRuns = sqliteTable(
  'scan_runs',
  {
  id: integer('id').primaryKey(), // GitHub's workflow run id
  assetId: integer('asset_id')
    .notNull()
    .references(() => assets.id, { onDelete: 'cascade' }),
  event: text('event').notNull(),
  branch: text('branch'),
  headSha: text('head_sha').notNull(),
  htmlUrl: text('html_url').notNull(),
  status: text('status', { enum: RUN_STATUSES }).notNull(),
  /** GitHub keeps the run id when a run is re-run; the attempt tells spar there are new results to collect. */
  attempt: integer('attempt').notNull().default(1),
  /** Why a run was skipped or failed, or which scanners did not complete. */
  note: text('note'),
  findingCount: integer('finding_count'),
  completedAt: integer('completed_at', { mode: 'timestamp' }).notNull(),
  createdAt: createdAt(),
  },
  (t) => [index('scan_runs_asset').on(t.assetId)],
);

/**
 * dependency, license, code, secret, iac: from repository scans (dependency also covers a host's OS packages).
 * web, tls, dns: from checking a domain from outside. host: a server's setup, from its agent.
 */
export const FINDING_KINDS = ['dependency', 'license', 'code', 'secret', 'iac', 'web', 'tls', 'dns', 'host'] as const;
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export const FINDING_STATUSES = ['open', 'fixed', 'ignored'] as const;
/**
 * Why a vulnerability in a package does not affect the software that ships it: CycloneDX's justifications,
 * which is what a VEX document has to give (packages/vex.ts).
 */
export const JUSTIFICATIONS = [
  'code_not_present',
  'code_not_reachable',
  'requires_configuration',
  'requires_dependency',
  'requires_environment',
  'protected_by_compiler',
  'protected_at_runtime',
  'protected_at_perimeter',
  'protected_by_mitigating_control',
] as const;
export type Justification = (typeof JUSTIFICATIONS)[number];
export type FindingKind = (typeof FINDING_KINDS)[number];
export type Severity = (typeof SEVERITIES)[number];
export type FindingStatus = (typeof FINDING_STATUSES)[number];

/** "Ignore this, and whatever is found later like it", on one asset. What `match` covers: scans/ignore-rules.ts. */
export const ignoreRules = sqliteTable(
  'ignore_rules',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    assetId: integer('asset_id')
      .notNull()
      .references(() => assets.id, { onDelete: 'cascade' }),
    match: text('match').notNull(),
    reason: text('reason').notNull(),
    until: integer('until', { mode: 'timestamp' }),
    createdAt: createdAt(),
  },
  (t) => [uniqueIndex('ignore_rules_asset_match').on(t.assetId, t.match)],
);
export type IgnoreRule = typeof ignoreRules.$inferSelect;

/** A problem found on an asset, deduplicated across runs (and scanners) by its fingerprint. */
export const findings = sqliteTable(
  'findings',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    assetId: integer('asset_id')
      .notNull()
      .references(() => assets.id, { onDelete: 'cascade' }),
    /**
     * A more precise owner, when spar can prove it: PHP 7.4 on a shared host that serves blog.acme.com belongs
     * to that domain's projects only. Without it, the finding shows wherever its asset does.
     */
    attributedAssetId: integer('attributed_asset_id').references(() => assets.id, { onDelete: 'set null' }),
    /** The evidence for the attribution, shown next to the finding. */
    attribution: text('attribution'),
    fingerprint: text('fingerprint').notNull(),
    /** The issue this finding belongs to (see grouping.ts): its package for dependencies, else itself. */
    issueKey: text('issue_key').notNull(),
    kind: text('kind', { enum: FINDING_KINDS }).notNull(),
    tool: text('tool').notNull(),
    ruleId: text('rule_id').notNull(),
    title: text('title').notNull(),
    severity: text('severity', { enum: SEVERITIES }).notNull(),
    file: text('file'),
    line: integer('line'),
    /** CVE or GHSA id, for dependency findings: joins to the exploitability data. */
    vulnerabilityId: text('vulnerability_id'),
    /** Kind-specific facts (package versions, CWE, every location of a repeated secret), as JSON. */
    details: text('details', { mode: 'json' }).$type<Record<string, unknown>>().notNull(),
    status: text('status', { enum: FINDING_STATUSES }).notNull().default('open'),
    /** On an open finding: what was said about the version before this one, which nobody confirmed for this one. */
    ignoredReason: text('ignored_reason'),
    /** Set: ignored because it does not affect us, which goes in the VEX. Null: any other reason to ignore it. */
    justification: text('justification', { enum: JUSTIFICATIONS }),
    ignoredAt: integer('ignored_at', { mode: 'timestamp' }),
    /** Someone wants to see it, whatever reason spar has to put it aside (scans/auto-ignore.ts). */
    keepOpen: integer('keep_open', { mode: 'boolean' }).notNull().default(false),
    /** Ignored until then. On an open finding: that day has come. */
    ignoredUntil: integer('ignored_until', { mode: 'timestamp' }),
    /** The rule it is ignored with, which also covers what is found later. */
    ignoreRuleId: integer('ignore_rule_id').references(() => ignoreRules.id, { onDelete: 'set null' }),
    /** Nobody looked at it: the rule ignored it when it was found. On an open finding: until it was exploited. */
    autoIgnored: integer('auto_ignored', { mode: 'boolean' }).notNull().default(false),
    /** The CI run that found it, for repository scans; null for checks spar runs itself (domains). */
    firstSeenRunId: integer('first_seen_run_id'),
    lastSeenRunId: integer('last_seen_run_id'),
    firstSeenAt: integer('first_seen_at', { mode: 'timestamp' }).notNull(),
    lastSeenAt: integer('last_seen_at', { mode: 'timestamp' }).notNull(),
    fixedAt: integer('fixed_at', { mode: 'timestamp' }),
    /**
     * Someone said it is fixed. The next look at the asset either confirms it (and clears this) or reopens it. On a
     * secret it stays, as no scan can confirm that.
     */
    markedFixedAt: integer('marked_fixed_at', { mode: 'timestamp' }),
    /** What whoever marked it fixed said about how: a commit, a link. Kept once a scan agrees, and when it comes back. */
    fixedNote: text('fixed_note'),
    /** Open again after having been fixed, or marked so (then markedFixedAt says when). */
    reopenedAt: integer('reopened_at', { mode: 'timestamp' }),
    /**
     * Secrets: when a scan first saw it gone from the code, or found it only in git history. It works until it is
     * rotated, so that does not fix it.
     */
    goneAt: integer('gone_at', { mode: 'timestamp' }),
    /** Secrets: a scan once found it outside tests and examples, or in too many places to tell. So it was real, and is never put aside again. */
    seenOutsideTests: integer('seen_outside_tests', { mode: 'boolean' }),
  },
  (t) => [
    uniqueIndex('findings_asset_fingerprint').on(t.assetId, t.fingerprint),
    index('findings_status_asset').on(t.status, t.assetId),
    index('findings_attributed_asset').on(t.attributedAssetId),
  ],
);

/** spar's review comment on a pull request: one per PR, edited in place on every new scan of it. */
export const pullRequestReviews = sqliteTable(
  'pull_request_reviews',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    repositoryId: integer('repository_id')
      .notNull()
      .references(() => repositories.id, { onDelete: 'cascade' }),
    number: integer('number').notNull(),
    commentId: integer('comment_id'),
    headSha: text('head_sha').notNull(),
    runId: integer('run_id').notNull(),
    newCount: integer('new_count').notNull(),
    fixedCount: integer('fixed_count').notNull(),
    updatedAt: integer('updated_at', { mode: 'timestamp' }).notNull(),
  },
  (t) => [uniqueIndex('pull_request_reviews_repository_number').on(t.repositoryId, t.number)],
);

/** Exploitability data for vulnerabilities spar has seen: EPSS scores and CISA's Known Exploited list. */
export const vulnerabilityIntel = sqliteTable('vulnerability_intel', {
  id: text('id').primaryKey(), // CVE id
  epss: real('epss'),
  epssPercentile: real('epss_percentile'),
  knownExploited: integer('known_exploited', { mode: 'boolean' }).notNull().default(false),
  updatedAt: integer('updated_at', { mode: 'timestamp' }).notNull(),
});

export type Repository = typeof repositories.$inferSelect;
export type Installation = typeof installations.$inferSelect;
export type GithubAppRow = typeof githubApp.$inferSelect;
export type Finding = typeof findings.$inferSelect;
export type Asset = typeof assets.$inferSelect;
export type Project = typeof projects.$inferSelect;
export type ScanRun = typeof scanRuns.$inferSelect;

/** The packages a repository depends on, from its latest default-branch scan: what new advisories are matched against. */
export const packages = sqliteTable(
  'packages',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    assetId: integer('asset_id')
      .notNull()
      .references(() => assets.id, { onDelete: 'cascade' }),
    /** trivy's package type (npm, pip…), and the lockfile or manifest. */
    type: text('type').notNull(),
    target: text('target').notNull(),
    name: text('name').notNull(),
    version: text('version').notNull(),
    direct: integer('direct', { mode: 'boolean' }).notNull(),
    /** Only used to build or test the software: not in its SBOM. */
    dev: integer('dev', { mode: 'boolean' }).notNull().default(false),
    /** For one the repository does not ask for itself: up to three ways it gets in, from a direct dependency down. */
    via: text('via', { mode: 'json' }).$type<Array<Array<{ name: string; version: string }>>>(),
    /** Where the code imports it (spar-action 1.3 and up). Null: not looked at. */
    usedIn: text('used_in', { mode: 'json' }).$type<PackageUse>(),
    /** Its package URL, as trivy writes it: how an SBOM names a package. Null until a scan since spar kept them. */
    purl: text('purl'),
    /** SPDX ids or expressions where possible, else as the package words it. Null: not known. */
    licenses: text('licenses', { mode: 'json' }).$type<string[]>(),
  },
  (t) => [index('packages_asset').on(t.assetId)],
);

export interface PackageUse {
  total: number;
  /** The first few. */
  places: Array<{ file: string; line: number }>;
}

/** What vulnerabilities mean, in plain words: written once for each, from its advisory (explain.service.ts). */
export const explanations = sqliteTable('explanations', {
  /** Vulnerability, ecosystem and package. */
  key: text('key').primaryKey(),
  advisory: text('advisory').notNull(),
  explanation: text('explanation', { mode: 'json' }).$type<Explanation>(),
  createdAt: createdAt(),
});

export interface Explanation {
  headline: string;
  what: string;
  affected: string;
  fix: string;
  model: string;
}

export const PENTEST_STATUSES = ['queued', 'running', 'done', 'stopped', 'failed'] as const;

/** Pentests of a domain and what each found: a record of that day, whatever happens to the issues later. */
export const pentests = sqliteTable(
  'pentests',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    assetId: integer('asset_id').notNull().references(() => assets.id, { onDelete: 'cascade' }),
    hostname: text('hostname').notNull(),
    status: text('status', { enum: PENTEST_STATUSES }).notNull().default('queued'),
    error: text('error'),
    /** Email of who started it. */
    startedBy: text('started_by').notNull(),
    requestedAt: createdAt(),
    startedAt: integer('started_at', { mode: 'timestamp' }),
    finishedAt: integer('finished_at', { mode: 'timestamp' }),
    percent: integer('percent').notNull().default(0),
    requests: integer('requests').notNull().default(0),
    /** How many of nuclei's templates it ran, and from which release of them. */
    templates: integer('templates'),
    templatesVersion: text('templates_version'),
    results: text('results', { mode: 'json' }).$type<PentestResult[]>(),
  },
  (t) => [index('pentests_asset').on(t.assetId)],
);

export type Pentest = typeof pentests.$inferSelect;

export interface PentestResult {
  key: string;
  template: string;
  title: string;
  severity: Severity;
  /** The address it was found at. */
  at: string;
  /** What gave it away: names, versions. Never a leaked secret. */
  found: string[];
  description: string | null;
  impact: string | null;
  fix: string | null;
  references: string[];
  cves: string[];
  cwes: string[];
  cvss: number | null;
  /** The request as a curl command, to see it again. */
  request: string | null;
}

/** Licenses looked up at deps.dev for packages whose lockfile does not say. An empty list: deps.dev does not know either. */
export const packageLicenses = sqliteTable(
  'package_licenses',
  {
    ecosystem: text('ecosystem').notNull(),
    name: text('name').notNull(),
    version: text('version').notNull(),
    licenses: text('licenses', { mode: 'json' }).$type<string[]>().notNull(),
    checkedAt: integer('checked_at', { mode: 'timestamp' }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.ecosystem, t.name, t.version] })],
);

/** OSV advisories spar has matched, cached until OSV says one was modified. Only what spar uses is kept. */
export const advisories = sqliteTable('advisories', {
  id: text('id').primaryKey(),
  modified: text('modified').notNull(),
  data: text('data', { mode: 'json' }).notNull().$type<AdvisoryData>(),
});

export interface AdvisoryData {
  aliases: string[];
  summary: string | null;
  published: string | null;
  withdrawn: boolean;
  /** GitHub's rating (critical, high, moderate, low), when the advisory has one. */
  ratedSeverity: string | null;
  cvssV3: string | null;
  url: string | null;
  /** Fixed versions per affected package, keyed by `${ecosystem}:${name}`. */
  fixed: Record<string, string[]>;
}

/**
 * When each source (a tool, a scanner check, an agent area) first completed on an asset. Findings from a
 * source's first run are the asset's baseline, not news, so they never alert.
 */
export const assetSources = sqliteTable(
  'asset_sources',
  {
    assetId: integer('asset_id')
      .notNull()
      .references(() => assets.id, { onDelete: 'cascade' }),
    source: text('source').notNull(),
    firstCompletedAt: integer('first_completed_at', { mode: 'timestamp' }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.assetId, t.source] })],
);

export const ALERT_REASONS = ['critical', 'exploited'] as const;

/**
 * Each finding alerts at most once per reason (a critical finding; a finding exploited in the wild), so a new
 * critical CVE in a package that already has an issue is still news. Baseline rows are recorded unsent and
 * never go out. Messages group findings by issue.
 */
export const alerts = sqliteTable(
  'alerts',
  {
    assetId: integer('asset_id')
      .notNull()
      .references(() => assets.id, { onDelete: 'cascade' }),
    fingerprint: text('fingerprint').notNull(),
    reason: text('reason', { enum: ALERT_REASONS }).notNull(),
    createdAt: integer('created_at', { mode: 'timestamp' }).notNull(),
    /** Null: a baseline record (never sent), or not delivered yet. */
    sentAt: integer('sent_at', { mode: 'timestamp' }),
    baseline: integer('baseline', { mode: 'boolean' }).notNull().default(false),
  },
  (t) => [primaryKey({ columns: [t.assetId, t.fingerprint, t.reason] })],
);

/**
 * A repository's GitHub releases. pending: to be scanned; listed: from before spar looked, scanned on request;
 * scanning: spar's workflow runs on its tag; ready: its SBOM is kept, and never changes; failed: see note.
 */
export const RELEASE_STATUSES = ['listed', 'pending', 'scanning', 'ready', 'failed'] as const;
export const releases = sqliteTable(
  'releases',
  {
    id: integer('id').primaryKey(), // GitHub's release id
    assetId: integer('asset_id')
      .notNull()
      .references(() => assets.id, { onDelete: 'cascade' }),
    tag: text('tag').notNull(),
    publishedAt: integer('published_at', { mode: 'timestamp' }).notNull(),
    status: text('status', { enum: RELEASE_STATUSES }).notNull(),
    note: text('note'),
    /** The commit its tag pointed at when the scan started; the scan must be of this one. */
    commit: text('commit'),
    requestedAt: integer('requested_at', { mode: 'timestamp' }),
    /** CycloneDX JSON, as made when the release was scanned. */
    sbom: text('sbom'),
  },
  (t) => [index('releases_asset').on(t.assetId)],
);
