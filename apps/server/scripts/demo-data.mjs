/**
 * Fills a new, throwaway database with an agency's worth of assets, to judge screens at a realistic size:
 * 10 projects, 30 repositories, 7 domains and 5 servers, with problems that repeat across them.
 *
 *   pnpm build && DATABASE_PATH=/tmp/demo/spar.db node scripts/demo-data.mjs [--quiet]
 *   SPAR_VULNERABILITY_INTEL=off SPAR_DOMAIN_CHECK_HOURS=0 … start spar on that database
 *
 * --quiet leaves out everything critical or exploited: the good day. Log in as demo@spar.test with the
 * password below. Findings go through the same rules and store as real ones; nothing is contacted.
 */
import { existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import Database from 'better-sqlite3';
import { drizzle } from 'drizzle-orm/better-sqlite3';
import { migrate } from 'drizzle-orm/better-sqlite3/migrator';
import { hashPassword } from '../dist/auth/password.js';
import * as schema from '../dist/db/schema.js';
import { evaluate } from '../dist/hosts/rules.js';
import { copyleftFindings } from '../dist/licenses/licenses.service.js';
import { buildSbom } from '../dist/packages/sbom.js';
import { FindingsStore } from '../dist/scans/findings-store.js';
import { issueKeyFor } from '../dist/scans/grouping.js';

const PASSWORD = 'demo password only';
const quiet = process.argv.includes('--quiet');
const path = process.env.DATABASE_PATH;
if (!path) throw new Error('Set DATABASE_PATH to a new file.');
if (existsSync(path)) throw new Error(`${path} exists already: demo data only goes into a new database.`);
mkdirSync(dirname(path), { recursive: true });
const sqlite = new Database(path);
sqlite.pragma('foreign_keys = ON');
const db = drizzle(sqlite, { schema });
migrate(db, { migrationsFolder: new URL('../drizzle', import.meta.url).pathname });
const store = new FindingsStore(db);

let seed = 7;
const rand = () => ((seed = (seed * 16807) % 2147483647) - 1) / 2147483646;
const chance = (p) => rand() < p;
const ago = (days) => new Date(Date.now() - days * 86_400_000);
const [FIRST, LATEST] = [ago(45), ago(0.2)];

db.insert(schema.users).values({ email: 'demo@spar.test', passwordHash: await hashPassword(PASSWORD) }).run();
db.insert(schema.settings).values({ key: 'alerts_declined', value: '1' }).run();
db.insert(schema.installations).values({ id: 1, accountLogin: 'acme', accountType: 'Organization', repositorySelection: 'selected' }).run();
db.insert(schema.vulnerabilityIntel)
  .values(['CVE-2023-4863', 'CVE-2021-44228'].map((id) => ({ id, epss: 0.94, epssPercentile: 0.99, knownExploited: true, updatedAt: new Date() })))
  .run();

const PROJECTS = {
  Shop: ['shop-web', 'shop-api', 'shop-worker', 'shop-ios'],
  Admin: ['admin-web', 'admin-api', 'design-system'],
  Billing: ['billing-api', 'invoices', 'tax-service'],
  'Customer portal': ['portal-web', 'portal-api', 'portal-mailer'],
  Marketing: ['website', 'blog', 'landing-pages'],
  Booking: ['booking-web', 'booking-api', 'calendar-sync'],
  Analytics: ['events-collector', 'reports', 'etl'],
  Logistics: ['routes-api', 'driver-app', 'labels'],
  Support: ['helpdesk', 'chat-widget'],
  Internal: ['infra', 'cli-tools', 'data-exports'],
};
const PYTHON = new Set(['etl', 'reports', 'labels', 'data-exports', 'tax-service']);
const JAVA = new Set(['routes-api']);
// package, installed, fixed, CVE, severity, title, share of repositories
const NPM = [
  ['next', '14.1.0', '14.2.25', 'CVE-2025-29927', 'critical', 'Authorization Bypass in Next.js Middleware', 0.3],
  ['minimist', '1.2.5', '1.2.6', 'CVE-2021-44906', 'critical', 'Prototype Pollution in minimist', 0.15],
  ['lodash', '4.17.20', '4.17.21', 'CVE-2021-23337', 'high', 'Command Injection in lodash', 0.5],
  ['axios', '1.5.0', '1.6.0', 'CVE-2023-45857', 'medium', 'Axios Cross-Site Request Forgery Vulnerability', 0.6],
  ['follow-redirects', '1.15.4', '1.15.6', 'CVE-2024-28849', 'medium', "follow-redirects' Proxy-Authorization header kept across hosts", 0.6],
  ['semver', '7.3.8', '7.5.2', 'CVE-2022-25883', 'high', 'semver vulnerable to Regular Expression Denial of Service', 0.7],
  ['express', '4.18.2', '4.19.2', 'CVE-2024-29041', 'medium', 'Express.js Open Redirect in malformed URLs', 0.5],
  ['ip', '1.1.8', null, 'CVE-2024-29415', 'high', 'ip SSRF improper categorization in isPublic', 0.25],
];
const PIP = [
  ['pillow', '9.5.0', '10.0.1', 'CVE-2023-4863', 'high', 'libwebp: OOB write in BuildHuffmanTable', 0.6],
  ['django', '3.2.13', '3.2.14', 'CVE-2022-34265', 'critical', 'Potential SQL injection via Trunc(kind) and Extract(lookup_name)', 0.4],
  ['requests', '2.31.0', '2.32.0', 'CVE-2024-35195', 'medium', 'Requests Session verify=False persists', 0.9],
  ['jinja2', '3.1.2', '3.1.4', 'CVE-2024-34064', 'medium', 'Jinja vulnerable to HTML attribute injection', 0.8],
];
const MAVEN = [['org.apache.logging.log4j:log4j-core', '2.14.1', '2.15.0', 'CVE-2021-44228', 'critical', 'Remote code injection in Log4j', 1]];
/** What else the lockfiles hold, for the package list and SBOMs: name, version, license. */
const REST = {
  npm: [['react', '18.3.1', 'MIT'], ['react-dom', '18.3.1', 'MIT'], ['zod', '3.23.8', 'MIT'], ['typescript', '5.5.4', 'Apache-2.0'], ['date-fns', '3.6.0', 'MIT'], ['caniuse-lite', '1.0.30001640', 'CC-BY-4.0'], ['jszip', '3.10.1', '(MIT OR GPL-3.0-or-later)'], ['sharp', '0.33.4', 'Apache-2.0'], ['@acme/design-system', '4.2.0', null], ['lru-cache', '10.4.3', 'ISC'], ['source-map', '0.7.4', 'BSD-3-Clause'], ['tslib', '2.6.3', '0BSD']],
  pip: [['numpy', '2.0.1', 'BSD-3-Clause'], ['pandas', '2.2.2', 'BSD-3-Clause'], ['certifi', '2024.7.4', 'MPL-2.0'], ['urllib3', '2.2.2', 'MIT'], ['psycopg2', '2.9.9', 'LGPL-3.0-or-later']],
  pom: [['org.slf4j:slf4j-api', '2.0.13', 'MIT'], ['com.google.guava:guava', '33.2.1-jre', 'Apache-2.0']],
};
const COPYLEFT = { labels: ['pip', 'PyMuPDF', '1.24.7', 'AGPL-3.0-only'], invoices: ['npm', 'itext7', '8.0.0', 'AGPL-3.0-only'], reports: ['pip', 'PyQt5', '5.15.11', 'GPL-3.0-only'] };
const purl = (type, name, version) => `pkg:${{ npm: 'npm', pip: 'pypi', pom: 'maven' }[type]}/${name.replace('@', '%40').replace(':', '/')}@${version}`;
const CODE = [
  ['spar.js.sql-string-building', 'A SQL query is built from strings.', 'high'],
  ['spar.js.inner-html', 'Unescaped HTML is written into the page.', 'medium'],
  ['spar.js.weak-hash', 'MD5 or SHA-1 is used where it matters.', 'low'],
];

const finding = (f) => ({ file: null, line: null, vulnerabilityId: null, details: {}, ...f, issueKey: issueKeyFor({ file: null, details: {}, ...f }) });
const calm = (f) => !quiet || (f.severity !== 'critical' && !['CVE-2023-4863', 'CVE-2021-44228'].includes(f.vulnerabilityId));

function dependency(type, target, [pkg, installed, fixed, cve, severity, title]) {
  return finding({
    fingerprint: `dependency:${type}:${target}:${pkg}:${cve}`, kind: 'dependency', tool: 'osv', ruleId: cve, title, severity, file: target, vulnerabilityId: cve,
    details: { ecosystem: type, package: pkg, installedVersion: installed, fixedVersion: fixed, url: `https://osv.dev/vulnerability/${cve}` },
  });
}

/** Two looks at an asset: the first is its baseline; the second fixes some findings and brings a few new ones. */
function twoLooks(assetId, findings, completed, inventory) {
  const kept = findings.filter(calm).map((f) => ({ f, when: chance(0.12) ? 'fixed' : chance(0.08) ? 'new' : 'both' }));
  const at = (skip) => ({ completed, failed: [], findings: kept.filter((k) => k.when !== skip).map((k) => k.f) });
  store.apply(assetId, at('new'), FIRST, null);
  store.apply(assetId, { ...at('fixed'), inventory }, LATEST, null);
}

const asset = (type, name) => db.insert(schema.assets).values({ type, name }).returning().get().id;
const projectIds = Object.fromEntries(Object.keys(PROJECTS).map((name) => [name, db.insert(schema.projects).values({ name }).returning().get().id]));
const link = (assetId, ...names) => names.forEach((n) => db.insert(schema.assetProjects).values({ assetId, projectId: projectIds[n] }).run());

let repoId = 100;
for (const [project, repos] of Object.entries(PROJECTS)) {
  for (const repo of repos) {
    const id = asset('repository', `acme/${repo}`);
    link(id, project);
    const waiting = !quiet && repo === 'driver-app';
    db.insert(schema.repositories)
      .values({
        id: ++repoId, assetId: id, installationId: 1, fullName: `acme/${repo}`, defaultBranch: 'main', private: true, archived: false,
        ...(waiting ? { setupStatus: 'pr_open', setupPrNumber: 12, setupPrUrl: `https://github.com/acme/${repo}/pull/12` } : { setupStatus: 'installed', active: true }),
      })
      .run();
    if (waiting) continue;
    const [type, target, known] = PYTHON.has(repo) ? ['pip', 'requirements.txt', PIP] : JAVA.has(repo) ? ['pom', 'pom.xml', MAVEN] : ['npm', 'package-lock.json', NPM];
    const findings = known.filter((k) => chance(k[6])).map((k) => dependency(type, target, k));
    if (type === 'npm') {
      for (const [ruleId, title, severity] of CODE) {
        if (chance(0.25)) findings.push(finding({ fingerprint: `code:${ruleId}:src/${repo}.js:1`, kind: 'code', tool: 'opengrep', ruleId, title, severity, file: 'src/index.js', line: 12 + Math.floor(rand() * 200), details: { message: title } }));
      }
    }
    if (['billing-api', 'invoices'].includes(repo)) {
      const file = 'config/.env';
      findings.push(finding({ fingerprint: `secret:stripe-access-token:${'c'.repeat(64)}`, kind: 'secret', tool: 'gitleaks', ruleId: 'stripe-access-token', title: 'Stripe Access Token', severity: 'high', file, line: 4, details: { locations: [{ file, line: 4 }] } }));
    }
    const inventory = [
      ...findings.filter((f) => f.kind === 'dependency').map((f) => [f.details.package, f.details.installedVersion, type === 'pom' ? 'Apache-2.0' : 'MIT']),
      ...REST[type],
      ...(COPYLEFT[repo]?.[0] === type ? [COPYLEFT[repo].slice(1)] : []),
    ].map(([name, version, license], i) => ({ type, target, name, version, direct: i % 2 === 0, purl: purl(type, name, version), licenses: license ? [license] : null }));
    findings.push(...copyleftFindings(inventory));
    twoLooks(id, findings, ['trivy', 'osv', 'licenses', 'opengrep', 'gitleaks'], inventory);
    db.insert(schema.scanRuns).values({ id: repoId, assetId: id, event: 'push', branch: 'main', headSha: 'demo', htmlUrl: `https://github.com/acme/${repo}/actions`, status: 'ingested', findingCount: findings.length, completedAt: LATEST }).run();
    if (repo === 'shop-web') {
      const repository = { name: `acme/${repo}`, url: `https://github.com/acme/${repo}`, commit: 'demo', packages: inventory };
      const sbom = JSON.stringify(buildSbom({ name: repository.name, repository, release: 'v2.4.0' }, [repository]));
      db.insert(schema.releases).values([
        { id: 3, assetId: id, tag: 'v2.4.0', publishedAt: ago(3), status: 'ready', commit: 'demo', sbom },
        { id: 2, assetId: id, tag: 'v2.3.1', publishedAt: ago(40), status: 'ready', commit: 'demo', sbom: sbom.replace('v2.4.0', 'v2.3.1') },
        { id: 1, assetId: id, tag: 'v2.3.0', publishedAt: ago(70), status: 'failed', note: 'spar’s workflow is not in this release: it was tagged before spar was added.' },
      ]).run();
    }
  }
}

const CHECKS = [
  ['transport.hsts', 'tls', 'medium', () => 'Your site isn’t telling browsers to stick to HTTPS', 0.7],
  ['transport.tls-weak-versions', 'tls', 'medium', (h) => `Deprecated TLS versions reachable on ${h}`, 0.4],
  ['headers.csp', 'web', 'low', (h) => `No Content-Security-Policy header on ${h}`, 0.9],
  ['headers.x-frame-options', 'web', 'medium', () => 'Your site can be embedded by anyone (clickjacking risk)', 0.6],
  ['headers.permissions-policy', 'web', 'low', (h) => `No \`Permissions-Policy\` header on ${h}`, 0.9],
  ['dns.dmarc', 'dns', 'medium', (h) => `No DMARC on ${h} — anyone can spoof your domain in email`, 0.6],
];
const DOMAINS = { 'shop.example': ['Shop'], 'admin.shop.example': ['Admin'], 'portal.example': ['Customer portal'], 'acme.example': ['Marketing'], 'blog.acme.example': ['Marketing'], 'booking.example': ['Booking'], 'help.acme.example': ['Support'] };
const HUES = [212, 262, 150, 18, 42, 330];
Object.entries(DOMAINS).forEach(([hostname, names], i) => {
  const id = asset('domain', hostname);
  if (hostname !== 'help.acme.example') {
    // Made-up favicons: a circle, a ring or a bar on a colour of its own.
    const shape = ['<circle cx="16" cy="16" r="7" fill="#fff"/>', '<circle cx="16" cy="16" r="7" fill="none" stroke="#fff" stroke-width="5"/>', '<path d="M9 22 23 10" stroke="#fff" stroke-width="6" stroke-linecap="round"/>'][i % 3];
    const data = Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="hsl(${HUES[i]} 70% 45%)"/>${shape}</svg>`);
    db.insert(schema.domainIcons).values({ assetId: id, contentType: 'image/svg+xml', data, hash: String(i) }).run();
  }
  link(id, ...names);
  db.insert(schema.domains).values({ assetId: id, hostname, verificationToken: 'demo', verifiedAt: FIRST, lastCheckedAt: LATEST }).run();
  const findings = CHECKS.filter((c) => chance(c[4])).map(([ruleId, kind, severity, title]) => finding({ fingerprint: ruleId, kind, tool: `spar-scan:${ruleId}`, ruleId, title: title(hostname), severity }));
  if (hostname === 'blog.acme.example') {
    findings.push(finding({ fingerprint: 'exposure.env', kind: 'web', tool: 'spar-scan:exposure.env', ruleId: 'exposure.env', title: 'Your /.env file is downloadable from the public internet', severity: 'critical' }));
  }
  twoLooks(id, findings, [...CHECKS.map((c) => `spar-scan:${c[0]}`), 'spar-scan:exposure.env']);
});

const OS_PACKAGES = [
  ['openssl', '3.0.2-0ubuntu1.10', '3.0.2-0ubuntu1.18', 'CVE-2024-5535', 'MEDIUM'], ['curl', '7.81.0-1ubuntu1.10', '7.81.0-1ubuntu1.14', 'CVE-2023-38545', 'HIGH'],
  ['perl', '5.34.0-3ubuntu1.1', '5.34.0-3ubuntu1.3', 'CVE-2023-47038', 'MEDIUM'], ['vim', '8.2.3995-1ubuntu2.8', '8.2.3995-1ubuntu2.15', 'CVE-2023-4752', 'MEDIUM'],
  ['sudo', '1.9.9-1ubuntu2.3', '1.9.9-1ubuntu2.4', 'CVE-2023-22809', 'HIGH'], ['glibc', '2.35-0ubuntu3.1', '2.35-0ubuntu3.4', 'CVE-2023-4911', 'HIGH'],
];
const SERVERS = {
  'web-1': { in: ['Shop', 'Admin'], passwords: true },
  'web-2': { in: ['Customer portal', 'Booking', 'Marketing'], passwords: true, redis: true },
  'db-1': { in: ['Shop', 'Billing'], quietDays: quiet ? 0 : 4 },
  'worker-1': { in: ['Analytics', 'Logistics'], passwords: true, root: true },
  'tools-1': { in: ['Internal'], root: true },
};
for (const [hostname, s] of Object.entries(SERVERS)) {
  const id = asset('host', hostname);
  link(id, ...s.in);
  const listener = (port, process, user = process) => ({ proto: 'tcp', address: '0.0.0.0', port, process, user });
  const report = {
    schema: 1, agentVersion: 'v0.2.0', collectedAt: LATEST.toISOString(),
    host: { hostname, os: { id: 'ubuntu', versionId: '22.04', prettyName: 'Ubuntu 22.04.4 LTS' }, arch: 'amd64', kernelRunning: '5.15.0-91-generic', kernelLatest: '5.15.0-122-generic', uptimeSeconds: 86_400 * 63, rebootRequired: hostname !== 'tools-1' },
    listeners: [listener(22, 'sshd', 'root'), listener(80, 'nginx', 'root'), listener(443, 'nginx', 'root'), ...(s.redis ? [listener(6379, 'redis-server', 'redis')] : []), ...(s.root ? [listener(3000, 'node', 'root')] : [])],
    runtimes: [], firewall: { tool: 'none', active: false, defaultDeny: null }, docker: null, updates: { manager: 'apt', pending: 24, security: 9 }, sites: [], errors: {}, maintenance: { allowed: false, windowInstalled: false, held: false },
    ssh: { settings: { port: '22', permitrootlogin: 'prohibit-password', passwordauthentication: s.passwords ? 'yes' : 'no', permitemptypasswords: 'no' } },
    packages: { scanner: 'trivy', version: '0.77.0', vulns: OS_PACKAGES.map(([p, installed, fixed, cve, severity]) => ({ id: cve, package: p, source: p, installed, fixed, severity, title: `${p}: vulnerability in ${p}` })) },
  };
  const { packages, ...facts } = report;
  const at = s.quietDays ? ago(s.quietDays) : LATEST;
  db.insert(schema.hosts).values({ assetId: id, keyHash: `demo-${hostname}`, lastReportAt: at, agentVersion: 'v0.2.0', facts: { ...facts, packages: { scanner: 'trivy', version: '0.77.0', vulnerable: packages.vulns.length } } }).run();
  const results = evaluate(report, new Map([['ubuntu', []]]));
  store.apply(id, { ...results, findings: results.findings.filter(calm) }, FIRST, null);
}

const n = (t) => db.select().from(t).all().length;
console.log(`${n(schema.projects)} projects, ${n(schema.assets)} assets, ${n(schema.findings)} findings${quiet ? ' (quiet)' : ''}`);
sqlite.close();
