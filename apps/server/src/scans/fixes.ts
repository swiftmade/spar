import { osvEcosystem } from '../advisories/ecosystems.js';
import type { AssetType, FindingKind, Severity } from '../db/schema.js';
import { compareVersions, isCompatible, SEVERITY_RANK } from './grouping.js';
import { type Update, updateCommand } from './update-command.js';

/**
 * Issues grouped by what someone would do about them. The packages in a lockfile with a fix within their
 * major version are one update to run; a new major version is work of its own, once for every repository that needs it. Sixty vulnerable packages on a server are one update to install,
 * password logins on four servers are one setting. Issues stay per asset underneath; a fix only points at them.
 */

export interface FixableIssue {
  key: string;
  asset: { id: number; name: string; type: AssetType };
  projects: Array<{ id: number; name: string }>;
  kind: FindingKind;
  severity: Severity;
  title: string;
  knownExploited: boolean;
  upgradeTo: string | null;
  file?: string | null;
  findings: Array<{ ruleId: string; details: Record<string, unknown> }>;
}

export interface Fix {
  key: string;
  /** What to do, in words that hold for every asset in it. */
  title: string;
  severity: Severity;
  knownExploited: boolean;
  assets: FixableIssue['asset'][];
  projects: Array<{ id: number; name: string }>;
  /** The issues it clears, as `${asset.id}:${issue.key}`. */
  issues: string[];
  /** For the updates of one lockfile: which, and what to run if one command does it. */
  file: string | null;
  command: string | null;
}

export const issueRef = (i: { key: string; asset: { id: number } }) => `${i.asset.id}:${i.key}`;

/** What spar puts in front of people unasked, on the overview as in alerts: critical, or exploited in the wild. */
export const isUrgent = (i: { severity: Severity; knownExploited: boolean | null }) => i.knownExploited === true || i.severity === 'critical';

/** Fixes, most pressing first: exploited in the wild, then severity, then how many assets one covers. */
export function groupFixes(issues: FixableIssue[]): Fix[] {
  const groups = Map.groupBy(
    issues.map((issue) => ({ issue, ...fixFor(issue) })),
    (i) => i.key,
  );
  return [...groups]
    .map(([key, members]) => {
      const group = members.map((m) => m.issue);
      const [first] = members;
      return {
        key,
        title: first.update ? updateTitle(members.map((m) => m.update!)) : first.package ? upgradeTitle(first.package, group) : first.title,
        severity: group.reduce<Severity>((w, i) => (SEVERITY_RANK[i.severity] < SEVERITY_RANK[w] ? i.severity : w), 'info'),
        knownExploited: group.some((i) => i.knownExploited),
        assets: distinct(group.map((i) => i.asset)),
        projects: distinct(group.flatMap((i) => i.projects)).sort((a, b) => a.name.localeCompare(b.name)),
        issues: group.map(issueRef),
        file: first.update?.file ?? null,
        command: first.update ? updateCommand(members.map((m) => m.update!)) : null,
      };
    })
    .sort(
      (a, b) =>
        Number(b.knownExploited) - Number(a.knownExploited) ||
        SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
        b.assets.length - a.assets.length ||
        a.title.localeCompare(b.title),
    );
}

const distinct = <T extends { id: number }>(items: T[]): T[] => [...new Map(items.map((i) => [i.id, i])).values()];

/** Names the most pressing ones, as the issues come worst first. */
function updateTitle(updates: Update[]): string {
  const packages = [...new Set(updates.map((u) => shortName(u.package)))];
  if (packages.length === 1) {
    const targets = [...new Set(updates.map((u) => u.to))];
    return `Update ${packages[0]}${targets.length === 1 ? ` to ${targets[0]}` : ''}`;
  }
  if (packages.length <= 3) return `Update ${packages.slice(0, -1).join(', ')} and ${packages.at(-1)}`;
  return `Update ${packages.slice(0, 2).join(', ')} and ${packages.length - 2} more packages`;
}

const shortName = (pkg: string) => pkg.split(':').pop()!; // Maven's org.apache.logging.log4j:log4j-core

/** Names the version only when it is the same everywhere: assets on different release lines need different ones. */
function upgradeTitle(pkg: string, group: FixableIssue[]): string {
  const targets = [...new Set(group.map((i) => i.upgradeTo!))].sort(compareVersions);
  const name = shortName(pkg);
  return `Upgrade ${name}${targets.length === 1 ? ` to ${targets[0]}` : ''} (new major version)`;
}

function fixFor(issue: FixableIssue): { key: string; title: string; package?: string; update?: Update } {
  const [{ ruleId, details }] = issue.findings;
  switch (issue.kind) {
    case 'dependency': {
      if (issue.asset.type === 'host') return OS_UPDATES;
      const pkg = String(details.package ?? ruleId);
      const type = String(details.ecosystem ?? '');
      const id = `${osvEcosystem(type) ?? type}:${pkg}`; // npm, yarn and pnpm lockfiles hold the same packages
      const installed = typeof details.installedVersion === 'string' ? details.installedVersion : null;
      if (issue.upgradeTo && (!installed || isCompatible(installed, issue.upgradeTo)))
        return { key: `update:${issue.asset.id}:${issue.file ?? ''}`, title: '', update: { package: pkg, installed: installed ?? '', to: issue.upgradeTo, type, file: issue.file ?? null } };
      return issue.upgradeTo ? { key: `upgrade:${id}`, title: '', package: pkg } : { key: `unfixed:${id}`, title: `Decide on ${pkg}: no fixed version yet` };
    }
    case 'license': {
      const type = String(details.ecosystem ?? '');
      return { key: `license:${osvEcosystem(type) ?? type}:${String(details.package)}`, title: `Decide on ${String(details.package)}: its license is ${String(details.license)}` };
    }
    case 'secret':
      // The key holds the secret's hash, so one secret leaked in three repositories is rotated once.
      return { key: `secret:${issue.key}`, title: `Rotate the leaked ${ruleId.replaceAll('-', ' ')}` };
    case 'host':
      return hostFix(issue);
    default: {
      if (ruleId.startsWith('leak.')) return { key: `secret:${issue.key}`, title: `Rotate the ${issue.title.replace(/ in (your )?JavaScript.*$/, '')} exposed in your site’s JavaScript` };
      return { key: `rule:${ruleId}`, title: DOMAIN_ACTIONS[ruleId] ?? withoutAsset(issue) };
    }
  }
}

const OS_UPDATES = { key: 'os-updates', title: 'Install OS updates' };

/** Rules in hosts/rules.ts. Their issue keys are `single:host:<rule>:<subject>`. */
function hostFix(issue: FixableIssue): { key: string; title: string } {
  const [rule, subject = ''] = issue.key.replace(/^single:host:/, '').split(':');
  switch (rule) {
    case 'security-updates':
      return OS_UPDATES;
    case 'os-eol':
      return { key: 'host:os-eol', title: 'Move to a supported OS release' };
    case 'ssh':
      if (subject === 'root-password' || subject === 'passwords') return { key: 'host:ssh-passwords', title: 'Turn off SSH password logins' };
      if (subject === 'root-login') return { key: 'host:ssh-root', title: 'Turn off root logins over SSH' };
      return { key: 'host:ssh-empty', title: 'Forbid empty SSH passwords' };
    case 'exposed':
      return { key: `host:exposed:${subject}`, title: `Close ${issue.title.replace(/ accepts connections.*$/, '')} to the network (port ${subject})` };
    case 'app-direct':
      return { key: 'host:app-direct', title: 'Put apps behind the web server only' };
    case 'app-root':
    case 'php-root':
      return { key: 'host:app-root', title: 'Stop running apps as root' };
    case 'docker-privileged':
      return { key: 'host:docker-privileged', title: 'Run containers without privileged mode' };
    case 'docker-socket':
      return { key: 'host:docker-socket', title: 'Stop handing containers the Docker socket' };
    case 'reboot':
      return { key: 'host:reboot', title: 'Reboot to apply installed updates' };
    case 'restart':
      return { key: 'host:restart', title: 'Restart services still running an old version' };
    default:
      // End-of-life runtimes and images: the title names the version, which is what to act on.
      return { key: `host:${rule}:${issue.title}`, title: issue.title };
  }
}

const withoutAsset = (i: FixableIssue) => i.title.replace(` on ${i.asset.name}`, '').replace(/\.$/, '');

/** Domain checks (scanner/finding/catalog) as actions. Checks not listed keep their title, minus the hostname. */
const DOMAIN_ACTIONS: Record<string, string> = {
  'dns.dmarc': 'Enforce DMARC, so nobody can send mail as you',
  'dns.spf': 'Publish a strict SPF record',
  'exposure.subdomain-takeover': 'Remove DNS records that point at abandoned services',
  'exposure.env': 'Take the public .env file down and rotate what is in it',
  'exposure.git-config': 'Block public access to .git',
  'exposure.backup-files': 'Remove publicly downloadable backups',
  'exposure.vcs-files': 'Remove development files from the public site',
  'exposure.actuator': 'Close Spring Actuator to the public',
  'exposure.phpinfo': 'Remove the public phpinfo() page',
  'exposure.pprof': 'Close the Go pprof endpoint to the public',
  'exposure.django-debug': 'Turn off Django debug mode in production',
  'exposure.laravel-debug': 'Turn off Laravel debug mode in production',
  'exposure.symfony-debug': 'Turn off Symfony debug mode in production',
  'exposure.rails-info': 'Close the Rails info routes to the public',
  'exposure.openapi-docs': 'Take internal endpoints out of the public API docs',
  'exposure.version-disclosure': 'Stop sending software versions in response headers',
  'graphql.introspection': 'Turn off GraphQL introspection in production',
  'headers.csp': 'Add a Content-Security-Policy header',
  'headers.permissions-policy': 'Add a Permissions-Policy header',
  'headers.referrer-policy': 'Add a Referrer-Policy header',
  'headers.x-content-type-options': 'Add X-Content-Type-Options: nosniff',
  'headers.x-frame-options': 'Stop other sites from framing yours',
  'source-maps': 'Stop publishing source maps',
  'sentry.source-maps-public': 'Stop publishing source maps',
  'transport.hsts': 'Turn on HSTS',
  'transport.https': 'Serve the site over HTTPS',
  'transport.tls-weak-versions': 'Turn off TLS 1.0 and 1.1',
  'transport.cert-expiry': 'Renew the TLS certificate',
  'transport.cert-revoked': 'Replace the revoked TLS certificate',
  'transport.cert-trust': 'Install a TLS certificate browsers trust',
  'transport.cookie-security': 'Set Secure, HttpOnly and SameSite on cookies',
  'transport.cors-misconfig': 'Restrict CORS to origins you trust',
  'transport.mixed-content': 'Load everything over HTTPS',
};
