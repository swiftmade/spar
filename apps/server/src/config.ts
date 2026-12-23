import { dirname, resolve } from 'node:path';
import { z } from 'zod';
import { isTimeZone } from './github/schedule.js';

export const CONFIG = Symbol('CONFIG');

/**
 * Whether GitHub can deliver webhooks to this hostname: not loopback, not a private or link-local IPv4
 * address, and not a name that only resolves inside a network (no dot, or a local-only suffix).
 * SPAR_WEBHOOKS=on/off overrides the guess, e.g. for a public IPv6 address or a tunnel.
 */
function looksPublic(hostname: string): boolean {
  if (hostname.startsWith('[')) return false; // IPv6 literal: cannot tell cheaply, so use SPAR_WEBHOOKS=on if public
  const ip = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(hostname);
  if (ip) {
    const [a, b] = [Number(ip[1]), Number(ip[2])];
    return !(a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127));
  }
  return hostname.includes('.') && !/\.(localhost|local|internal|lan|home\.arpa|test)$/.test(hostname);
}

const withoutTrailingSlash = (v: string) => v.replace(/\/+$/, '');

const schema = z.object({
  SPAR_URL: z
    .url({ protocol: /^https?$/, error: 'SPAR_URL must be the http(s) URL people and GitHub use to reach spar' })
    .transform(withoutTrailingSlash),
  SPAR_SECRET_KEY: z.string().min(32, 'SPAR_SECRET_KEY must be at least 32 characters'),
  SPAR_SETUP_TOKEN: z.string().min(16, 'SPAR_SETUP_TOKEN must be at least 16 characters').optional(),
  DATABASE_PATH: z.string().default('/data/spar.db'),
  PORT: z.coerce.number().int().positive().default(3000),
  SPAR_ACTION_REF: z.string().default('swiftmade/spar-action@v1'),
  SPAR_WEBHOOKS: z.enum(['on', 'off']).optional(),
  SPAR_TIMEZONE: z
    .string()
    .default('UTC')
    .refine(isTimeZone, 'SPAR_TIMEZONE must be an IANA time zone, e.g. Europe/Amsterdam'),
  SPAR_VULNERABILITY_INTEL: z.enum(['on', 'off']).default('on'),
  SPAR_KEV_URL: z.url().default('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
  SPAR_EPSS_URL: z.url().default('https://api.first.org/data/v1/epss'),
  SPAR_OSV_URL: z.url().default('https://api.osv.dev/v1').transform(withoutTrailingSlash),
  SPAR_DEPS_DEV_URL: z.url().default('https://api.deps.dev').transform(withoutTrailingSlash),
  SPAR_EOL_URL: z.url().default('https://endoflife.date/api/v1').transform(withoutTrailingSlash),
  SPAR_ANTHROPIC_URL: z.url().default('https://api.anthropic.com').transform(withoutTrailingSlash),
  SPAR_POLL_INTERVAL_SECONDS: z.coerce.number().int().min(30).default(300),
  SPAR_SCANNER_BIN: z.string().default('spar-scan'),
  SPAR_NUCLEI_BIN: z.string().optional(),
  SPAR_DOMAIN_CHECK_HOURS: z.coerce.number().min(0).default(24),
  SPAR_DNS_SERVER: z.string().optional(),
  SPAR_DOMAINS_ALLOW_PRIVATE: z.enum(['on', 'off']).default('off'),
  GITHUB_URL: z.url().default('https://github.com').transform(withoutTrailingSlash),
  GITHUB_API_URL: z.url().default('https://api.github.com').transform(withoutTrailingSlash),
  SPAR_WEB_DIST: z.string().default(resolve(import.meta.dirname, '../../web/dist')),
});

export interface Config {
  url: string;
  /** False when GitHub cannot reach SPAR_URL (see looksPublic): spar then creates the App without a webhook and polls. */
  publiclyReachable: boolean;
  secureCookies: boolean;
  secretKey: string;
  setupToken?: string;
  databasePath: string;
  port: number;
  actionRef: string;
  /** The team's time zone: weekly scans run overnight here, Monday 01:00–05:00. */
  timeZone: string;
  /**
   * How often spar checks GitHub for changes it was not told about (SPAR_POLL_INTERVAL_SECONDS, default
   * 5 minutes). While webhooks are working, polling is only a safety net and backs off to hourly: see PollSchedule.
   */
  pollIntervalMs: number;
  /**
   * Exploitability data (CISA KEV, FIRST EPSS), end-of-life dates (endoflife.date), advisories (OSV) and licenses
   * (deps.dev) need internet access. Off: findings are ranked by severity only, hosts get no end-of-life
   * findings, dependencies are matched only by trivy, at scan time, and licenses come from lockfiles only.
   */
  vulnerabilityIntel: { kevUrl: string; epssUrl: string; eolUrl: string; osvUrl: string; depsDevUrl: string } | null;
  /** Where explanations are written, with the key from Settings. Only called when there is one. */
  anthropicUrl: string;
  /** The site scanner built from scanner/ (in the image: /usr/local/bin/spar-scan). */
  scannerBin: string;
  /** Runs pentests. Null: spar downloads it into nucleiDir, beside the database, for the first one. */
  nucleiBin: string | null;
  nucleiDir: string;
  /** How often each verified domain is checked (SPAR_DOMAIN_CHECK_HOURS, default 24); 0 checks only on request. */
  domainCheckIntervalMs: number;
  /**
   * Resolver for domain checks, host:port or a DNS-over-HTTPS URL (spar-scan's default: 1.1.1.1). A host:port
   * resolver also verifies domains; otherwise verification uses the system resolver.
   */
  dnsServer?: string;
  /**
   * Whether domains may resolve to private, loopback or link-local addresses (SPAR_DOMAINS_ALLOW_PRIVATE=on),
   * for internal sites. Off by default, so a domain pointed at e.g. a cloud metadata address is not probed.
   */
  domainsAllowPrivate: boolean;
  githubUrl: string;
  githubApiUrl: string;
  webDist: string;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  // An empty variable (e.g. `SPAR_SETUP_TOKEN=` left blank after first setup) means "not set".
  const parsed = schema.safeParse(Object.fromEntries(Object.entries(env).filter(([, v]) => v !== '')));
  if (!parsed.success) throw new Error(`Invalid configuration:\n${z.prettifyError(parsed.error)}`);
  const e = parsed.data;
  const url = new URL(e.SPAR_URL);
  const publiclyReachable = e.SPAR_WEBHOOKS ? e.SPAR_WEBHOOKS === 'on' : looksPublic(url.hostname);
  return {
    url: e.SPAR_URL,
    publiclyReachable,
    secureCookies: url.protocol === 'https:',
    secretKey: e.SPAR_SECRET_KEY,
    setupToken: e.SPAR_SETUP_TOKEN,
    databasePath: e.DATABASE_PATH,
    port: e.PORT,
    actionRef: e.SPAR_ACTION_REF,
    timeZone: e.SPAR_TIMEZONE,
    pollIntervalMs: e.SPAR_POLL_INTERVAL_SECONDS * 1000,
    vulnerabilityIntel: e.SPAR_VULNERABILITY_INTEL === 'on' ? { kevUrl: e.SPAR_KEV_URL, epssUrl: e.SPAR_EPSS_URL, eolUrl: e.SPAR_EOL_URL, osvUrl: e.SPAR_OSV_URL, depsDevUrl: e.SPAR_DEPS_DEV_URL } : null,
    anthropicUrl: e.SPAR_ANTHROPIC_URL,
    scannerBin: e.SPAR_SCANNER_BIN,
    nucleiBin: e.SPAR_NUCLEI_BIN ?? null,
    nucleiDir: resolve(dirname(e.DATABASE_PATH), 'nuclei'),
    domainCheckIntervalMs: e.SPAR_DOMAIN_CHECK_HOURS * 60 * 60 * 1000,
    dnsServer: e.SPAR_DNS_SERVER,
    domainsAllowPrivate: e.SPAR_DOMAINS_ALLOW_PRIVATE === 'on',
    githubUrl: e.GITHUB_URL,
    githubApiUrl: e.GITHUB_API_URL,
    webDist: e.SPAR_WEB_DIST,
  };
}
