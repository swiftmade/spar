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

db.insert(schema.vulnerabilityIntel).values([['CVE-2024-47764', 0.0004], ['CVE-2021-23337', 0.012], ['CVE-2024-28849', 0.0026]].map(([id, epss]) => ({ id, epss, epssPercentile: 0.1, updatedAt: new Date() }))).run();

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
  ['cookie', '0.5.0', '0.7.0', 'CVE-2024-47764', 'low', 'cookie accepts cookie name, path, and domain with out of bounds characters', 0.5],
  ['vite', '5.2.0', '5.2.14', 'CVE-2024-45811', 'medium', 'Vite\'s `server.fs.deny` is bypassed when using `?import&raw`', 0.5, true],
  ['braces', '3.0.2', '3.0.3', 'CVE-2024-4068', 'high', 'Uncontrolled resource consumption in braces', 0.6, true],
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
/** What brings in the packages no repository asks for itself, and where the code imports the rest. */
const BROUGHT_IN = { 'follow-redirects': [['axios', '1.5.0']], semver: [['jsonwebtoken', '9.0.0']], ip: [['socks-proxy-agent', '8.0.2'], ['socks', '2.7.1']], minimist: [['mkdirp', '0.5.5']], cookie: [['express', '4.18.2']], braces: [['chokidar', '3.6.0']] };
const IMPORTED = { lodash: ['src/orders/total.ts:3', 'src/orders/filters.ts:1', 'src/reports/group.ts:2'], axios: ['src/payments/client.ts:1', 'src/shipping/rates.ts:4'], express: ['src/server.ts:1'], next: ['src/middleware.ts:1', 'src/app/layout.tsx:2', 'src/app/page.tsx:1', 'src/app/cart/page.tsx:1', 'src/app/cart/actions.ts:3', 'src/lib/session.ts:2'], django: ['shop/models.py:1', 'shop/views.py:3'], pillow: ['media/thumbnails.py:5'], jsonwebtoken: ['src/auth/token.ts:1'] };
const used = (name) => ({ total: IMPORTED[name]?.length ?? 0, places: (IMPORTED[name] ?? []).map((at) => ({ file: at.split(':')[0], line: Number(at.split(':')[1]) })) });
const DEV = new Set(NPM.filter((k) => k[7]).map((k) => k[0]));
/** Written for the demo in the form Claude's take. The key is what explain.service.ts looks them up by. */
const EXPLAINED = {
  'CVE-2021-23337|npm|lodash': {
    advisory: '### Impact\n\n`lodash` versions before 4.17.21 are vulnerable to command injection through the `template` function.\n\n### Patches\n\nFixed in 4.17.21.',
    explanation: { headline: 'Attackers can run code on your server through lodash templates', what: 'lodash’s `_.template` turns text into a function and runs it. Someone who controls the template’s options can slip their own code into that function.', affected: 'You are affected if your code calls `_.template` with options that come from users. If you only use other lodash functions, this one does not reach you.', fix: 'Until you upgrade, do not pass user input to `_.template`.', model: 'demo' },
  },
  'CVE-2024-28849|npm|follow-redirects': {
    advisory: 'When using axios, its dependency follow-redirects only clears the authorization header during a cross-domain redirect, but allows the `proxy-authentication` header, which contains credentials too.\n\n## Steps To Reproduce & PoC\n\nSee the [advisory](https://github.com/advisories/GHSA-cxjh-pqwp-8mfp).\n\n```\nconst axios = require("axios");\n```\n\n### Impact\n\nThis vulnerability may lead to credentials leak.',
    explanation: { headline: 'Your proxy password can be sent to another website', what: 'When a request is redirected to a different site, follow-redirects removes the `Authorization` header but keeps `Proxy-Authorization`. The site at the other end then sees your proxy’s user name and password.', affected: 'You are affected if your server sends requests through a proxy that needs a password, and the address it calls can redirect elsewhere.', fix: 'axios brings it in, so updating axios usually updates it too.', model: 'demo' },
  },
  'CVE-2023-45857|npm|axios': { advisory: 'An issue discovered in Axios 0.8.1 through 1.5.1 inadvertently reveals the confidential XSRF-TOKEN stored in cookies by including it in the HTTP header X-XSRF-TOKEN for every request made to any host, allowing attackers to view sensitive information.' },
};
const purl = (type, name, version) => `pkg:${{ npm: 'npm', pip: 'pypi', pom: 'maven' }[type]}/${name.replace('@', '%40').replace(':', '/')}@${version}`;
const CODE = [
  ['spar.js.sql-string-building', 'A SQL query is built from strings.', 'high'],
  ['spar.js.inner-html', 'Unescaped HTML is written into the page.', 'medium'],
  ['spar.js.weak-hash', 'MD5 or SHA-1 is used where it matters.', 'low'],
];

const finding = (f) => ({ file: null, line: null, vulnerabilityId: null, details: {}, ...f, issueKey: issueKeyFor({ file: null, details: {}, ...f }) });
const calm = (f) => !quiet || (f.severity !== 'critical' && !['CVE-2023-4863', 'CVE-2021-44228'].includes(f.vulnerabilityId));

function dependency(type, target, [pkg, installed, fixed, cve, severity, title, , dev]) {
  return finding({
    fingerprint: `dependency:${type}:${target}:${pkg}:${cve}`, kind: 'dependency', tool: 'osv', ruleId: cve, title, severity, file: target, vulnerabilityId: cve,
    details: { ecosystem: type, package: pkg, installedVersion: installed, fixedVersion: fixed, ...(dev ? { dev: true } : {}), url: `https://osv.dev/vulnerability/${cve}` },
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
    if (type === 'npm' && chance(0.3)) findings.push(finding({ fingerprint: 'code:spar.js.eval-with-expression:test/helpers.js:1', kind: 'code', tool: 'opengrep', ruleId: 'spar.js.eval-with-expression', title: 'eval() runs whatever string it is given.', severity: 'high', file: 'test/helpers.js', line: 18, details: { message: 'eval() runs whatever string it is given. If any part comes from user input, this is code injection.', snippet: 'return eval(source);' } }));
    if (['billing-api', 'invoices'].includes(repo)) {
      const file = 'config/.env';
      findings.push(finding({ fingerprint: `secret:stripe-access-token:${'c'.repeat(64)}`, kind: 'secret', tool: 'gitleaks', ruleId: 'stripe-access-token', title: 'Stripe Access Token', severity: 'high', file, line: 4, details: { locations: [{ file, line: 4 }] } }));
    }
    const inventory = [
      ...findings.filter((f) => f.kind === 'dependency').map((f) => [f.details.package, f.details.installedVersion, type === 'pom' ? 'Apache-2.0' : 'MIT']),
      ...REST[type],
      ...(type === 'npm' ? [['jsonwebtoken', '9.0.0', 'MIT']] : []),
      ...(COPYLEFT[repo]?.[0] === type ? [COPYLEFT[repo].slice(1)] : []),
    ].map(([name, version, license], i) => ({ type, target, name, version, direct: type === 'npm' ? !BROUGHT_IN[name] : i % 2 === 0, dev: DEV.has(name), via: BROUGHT_IN[name] ? [[...BROUGHT_IN[name], [name, version]].map(([n, v]) => ({ name: n, version: v }))] : null, usedIn: type === 'pom' ? null : used(name), purl: purl(type, name, version), licenses: license ? [license] : null }));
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

// One finished pentest, with results in the form nuclei-output.ts gives them.
const shopDomain = db.select().from(schema.domains).all().find((d) => d.hostname === 'shop.example');
const result = (template, title, severity, path, x = {}) => ({ key: `${template}:${path}`, template, title, severity, at: `https://shop.example${path}`, found: [], description: null, impact: null, fix: null, references: [], cves: [], cwes: [], cvss: null, request: `curl 'https://shop.example${path}'`, ...x });
const shopResults = [
  ...(quiet ? [] : [result('CVE-2021-41773', 'Apache 2.4.49 - Path Traversal and Remote Code Execution', 'high', '/icons/.%2e/%2e%2e/%2e%2e/etc/passwd', { description: 'A flaw in how Apache HTTP Server 2.4.49 cleans up paths lets anyone read files outside the folders it should serve.', impact: 'Attackers can read configuration and source files, and with CGI turned on run commands on the server.', fix: 'Update Apache to 2.4.51 or later.', cves: ['CVE-2021-41773'], cwes: ['CWE-22'], cvss: 7.5, references: ['https://httpd.apache.org/security/vulnerabilities_24.html'] })]),
  result('git-config', 'Git Configuration - Detect', 'medium', '/.git/config', { description: 'The .git folder of the site is public, so its source code can be downloaded.', fix: 'Block access to /.git on the web server, or deploy without it.', cwes: ['CWE-200'] }),
  result('apache-server-status', 'Server Status Page - Detect', 'low', '/server-status', { description: 'Apache’s status page is public. It lists the requests being served, with visitors’ addresses.', fix: 'Allow /server-status from your own network only.' }),
  result('apache-detect', 'Apache Detection', 'info', '/', { found: ['Apache/2.4.49'] }),
  result('robots-txt', 'robots.txt endpoint', 'info', '/robots.txt'),
];
db.insert(schema.pentests).values({ assetId: shopDomain.assetId, hostname: 'shop.example', status: 'done', startedBy: 'demo@spar.test', requestedAt: ago(1), startedAt: ago(1), finishedAt: new Date(ago(1).getTime() + 9 * 60_000), percent: 100, requests: 11_846, templates: 7_423, templatesVersion: 'v10.5.4', results: shopResults }).run();

db.insert(schema.explanations).values(Object.entries(EXPLAINED).map(([key, e]) => ({ key, ...e }))).run();

const n = (t) => db.select().from(t).all().length;
console.log(`${n(schema.projects)} projects, ${n(schema.assets)} assets, ${n(schema.findings)} findings${quiet ? ' (quiet)' : ''}`);
sqlite.close();
