import { Inject, Injectable, Logger } from '@nestjs/common';
import { z } from 'zod';
import { CONFIG, type Config } from '../config.js';
import type { EolData, Release } from './rules.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const RETRY_MS = 60 * 60 * 1000;

const productSchema = z.object({
  result: z.object({
    releases: z.array(
      z.object({
        name: z.string(),
        isEol: z.boolean(),
        eolFrom: z.string().nullable().optional(),
        latest: z.object({ name: z.string() }).nullable().optional(),
      }),
    ),
  }),
});

/**
 * Release lines and their end-of-life dates, from endoflife.date, cached for a day per product. Needs
 * internet access, like the exploitability data: off with SPAR_VULNERABILITY_INTEL=off.
 */
@Injectable()
export class EolService {
  private readonly log = new Logger(EolService.name);
  private readonly cache = new Map<string, { releases: Release[] | null; until: number }>();

  constructor(@Inject(CONFIG) private readonly config: Config) {}

  async lookup(products: string[]): Promise<EolData> {
    const entries = await Promise.all(products.map(async (p) => [p, await this.releases(p)] as const));
    return new Map(entries);
  }

  private async releases(product: string): Promise<Release[] | null> {
    const base = this.config.vulnerabilityIntel?.eolUrl;
    if (!base) return null;
    const cached = this.cache.get(product);
    if (cached && cached.until > Date.now()) return cached.releases;
    let releases: Release[] | null = null;
    try {
      const res = await fetch(`${base}/products/${encodeURIComponent(product)}`, { signal: AbortSignal.timeout(15_000) });
      if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
      releases = productSchema.parse(await res.json()).result.releases.map((r) => ({
        name: r.name,
        isEol: r.isEol,
        eolFrom: r.eolFrom ?? null,
        latest: r.latest ?? null,
      }));
    } catch (e) {
      this.log.warn(`End-of-life data for ${product} could not be fetched: ${(e as Error).message}`);
    }
    this.cache.set(product, { releases, until: Date.now() + (releases ? DAY_MS : RETRY_MS) });
    return releases;
  }
}
