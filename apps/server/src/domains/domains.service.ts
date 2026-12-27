import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { Inject, Injectable, Logger, type OnApplicationBootstrap, type OnApplicationShutdown } from '@nestjs/common';
import { and, eq, isNotNull, isNull, lt, or } from 'drizzle-orm';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { assetProjects, assets, domainIcons, domains, type IncompleteCheck } from '../db/schema.js';
import { AlertsService } from '../alerts/alerts.service.js';
import { FindingsStore } from '../scans/findings-store.js';
import { SerialQueue } from '../serial-queue.js';
import { parseScanOutput, type SiteIcon } from './scan-output.js';
import { lookupTxt } from './txt-lookup.js';

const MAX_OUTPUT_BYTES = 20 * 1024 * 1024;
const CHECK_TIMEOUT_MS = 5 * 60 * 1000;

/** The TXT record that proves control of a domain: `_spar.<hostname>` with value `spar-verification=<token>`. */
export const verificationRecord = (hostname: string, token: string) => ({ name: `_spar.${hostname}`, value: `spar-verification=${token}` });

/**
 * Domains checked from outside with spar-scan (the scanner/ directory): headers, TLS, DNS, exposed files,
 * leaked keys. A domain is checked only while its TXT record is in place: it is looked up before every
 * check, so a domain that lapses or changes hands stops being checked. Checks run one at a time, and each
 * domain at most every SPAR_DOMAIN_CHECK_HOURS.
 */
@Injectable()
export class DomainsService implements OnApplicationBootstrap, OnApplicationShutdown {
  private readonly log = new Logger(DomainsService.name);
  private readonly queue = new SerialQueue();
  /** Checks that are waiting or running, by asset. */
  private readonly checks = new Map<number, Promise<void>>();
  private timer?: NodeJS.Timeout;
  /** Replaced in tests. */
  lookupTxt = (name: string, wanted: string) => lookupTxt(name, wanted, this.resolver());

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly store: FindingsStore,
    private readonly alerts: AlertsService,
  ) {}

  onApplicationBootstrap() {
    if (this.config.domainCheckIntervalMs <= 0) return;
    const tick = () => void this.checkDue().catch((e) => this.log.warn(`Checking domains failed: ${(e as Error).message}`));
    this.timer = setInterval(tick, 15 * 60 * 1000);
    this.timer.unref();
    tick();
  }

  onApplicationShutdown() {
    clearInterval(this.timer);
  }

  /** Adds a domain (and puts it in a project); null when the hostname is already added. */
  add(hostname: string, projectId?: number): number | null {
    try {
      return this.db.transaction((tx) => {
        const asset = tx.insert(assets).values({ type: 'domain', name: hostname }).returning({ id: assets.id }).get();
        tx.insert(domains).values({ assetId: asset.id, hostname, verificationToken: randomBytes(16).toString('hex') }).run();
        if (projectId) tx.insert(assetProjects).values({ assetId: asset.id, projectId }).run();
        return asset.id;
      });
    } catch (e) {
      if ((e as { code?: string }).code === 'SQLITE_CONSTRAINT_UNIQUE') return null;
      throw e;
    }
  }

  /** Looks for the TXT record; once found, the domain is verified and its first check starts. */
  async verify(assetId: number): Promise<{ verified: boolean; found: string[] }> {
    const domain = this.db.select().from(domains).where(eq(domains.assetId, assetId)).get();
    if (!domain) throw new Error('not a domain');
    if (domain.verifiedAt) return { verified: true, found: [] };
    const found = await this.lookupRecord(domain);
    if (!found.includes(verificationRecord(domain.hostname, domain.verificationToken).value)) return { verified: false, found };
    this.db.update(domains).set({ verifiedAt: new Date() }).where(eq(domains.assetId, assetId)).run();
    void this.check(assetId).catch((e) => this.log.warn(`Checking ${domain.hostname} failed: ${(e as Error).message}`));
    return { verified: true, found };
  }

  /** Checks one verified domain now; a request for a domain whose check is already waiting or running joins it. */
  check(assetId: number): Promise<void> {
    const existing = this.checks.get(assetId);
    if (existing) return existing;
    const check = this.queue.run(() => this.runCheck(assetId)).finally(() => this.checks.delete(assetId));
    this.checks.set(assetId, check);
    return check;
  }

  isChecking(assetId: number): boolean {
    return this.checks.has(assetId);
  }

  /** Every verified domain whose last check is older than the interval. */
  async checkDue(now = Date.now()): Promise<void> {
    const due = this.db
      .select({ assetId: domains.assetId })
      .from(domains)
      .where(
        and(
          isNotNull(domains.verifiedAt),
          or(isNull(domains.lastCheckedAt), lt(domains.lastCheckedAt, new Date(now - this.config.domainCheckIntervalMs))),
        ),
      )
      .all();
    for (const d of due) await this.check(d.assetId);
  }

  idle(): Promise<void> {
    return this.queue.idle();
  }

  find(assetId: number) {
    return this.db.select().from(domains).where(eq(domains.assetId, assetId)).get();
  }

  /** Why the domain may not be tested now: its record is looked up again. Null when it is still ours. */
  async ownershipProblem(assetId: number): Promise<string | null> {
    const domain = this.find(assetId);
    if (!domain?.verifiedAt) return 'The domain is not verified.';
    const record = verificationRecord(domain.hostname, domain.verificationToken);
    return (await this.lookupRecord(domain)).includes(record.value) ? null : `The TXT record ${record.name} is gone, so spar did not start. Put it back and try again.`;
  }

  private lookupRecord(domain: { hostname: string; verificationToken: string }): Promise<string[]> {
    const { name, value } = verificationRecord(domain.hostname, domain.verificationToken);
    return this.lookupTxt(name, value);
  }

  private async runCheck(assetId: number): Promise<void> {
    const domain = this.db.select().from(domains).where(eq(domains.assetId, assetId)).get();
    if (!domain?.verifiedAt) return;
    await this.checkDomain(domain);
  }

  private async checkDomain(domain: typeof domains.$inferSelect): Promise<void> {
    const assetId = domain.assetId;
    const at = new Date();
    let error: string | null = null;
    const record = verificationRecord(domain.hostname, domain.verificationToken);
    if (!(await this.lookupRecord(domain)).includes(record.value)) {
      error = `The TXT record ${record.name} is gone, so spar stopped checking this domain. Put it back to resume.`;
      this.db.update(domains).set({ lastCheckedAt: at, lastError: error, incomplete: null }).where(eq(domains.assetId, assetId)).run();
      return;
    }
    let incomplete: IncompleteCheck[] | null = null;
    try {
      const output = parseScanOutput(await this.runScanner(domain.hostname));
      if (output.ok) {
        this.keepIcon(assetId, output.icon);
        incomplete = output.incomplete;
        await this.alerts.afterApply(assetId, this.store.apply(assetId, output.results, at, null, { triesCount: true }));
      }
      else error = output.error;
    } catch (e) {
      error = (e as Error).message;
    }
    if (error) this.log.warn(`Checking ${domain.hostname}: ${error}`);
    this.db.update(domains).set({ lastCheckedAt: at, lastError: error, incomplete }).where(eq(domains.assetId, assetId)).run();
  }

  private keepIcon(assetId: number, icon: SiteIcon | null) {
    if (!icon) {
      this.db.delete(domainIcons).where(eq(domainIcons.assetId, assetId)).run();
      return;
    }
    const row = { ...icon, hash: createHash('sha256').update(icon.data).digest('hex').slice(0, 12) };
    this.db.insert(domainIcons).values({ assetId, ...row }).onConflictDoUpdate({ target: domainIcons.assetId, set: row }).run();
  }

  private runScanner(hostname: string): Promise<string> {
    const args = ['--page-crawl-limit', '-1'];
    if (this.config.dnsServer) args.push('--dns-server', this.config.dnsServer);
    if (this.config.domainsAllowPrivate) args.push('--allow-private-ips');
    args.push(hostname);
    return new Promise((resolve, reject) => {
      const child = spawn(this.config.scannerBin, args, { stdio: ['ignore', 'pipe', 'pipe'], timeout: CHECK_TIMEOUT_MS });
      const out: Buffer[] = [];
      let size = 0;
      let stderr = '';
      child.stdout.on('data', (b: Buffer) => {
        size += b.length;
        if (size > MAX_OUTPUT_BYTES) child.kill();
        else out.push(b);
      });
      child.stderr.on('data', (b: Buffer) => (stderr = (stderr + b.toString()).slice(-2000)));
      child.on('error', (e) => reject(new Error(`Could not run the site scanner (${this.config.scannerBin}): ${e.message}`)));
      child.on('close', (code, signal) => {
        if (signal) reject(new Error(size > MAX_OUTPUT_BYTES ? 'The check produced too much output.' : 'The check timed out.'));
        else if (code !== 0) reject(new Error(stderr.trim() || `The site scanner exited with code ${code}.`));
        else resolve(Buffer.concat(out).toString());
      });
    });
  }

  private resolver(): Resolver {
    const r = new Resolver({ timeout: 5000, tries: 2 });
    // A DNS-over-HTTPS server only means something to spar-scan; verification then uses the system resolver.
    if (this.config.dnsServer && !this.config.dnsServer.startsWith('https://')) r.setServers([this.config.dnsServer]);
    return r;
  }
}
