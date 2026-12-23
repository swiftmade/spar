import { Resolver } from 'node:dns/promises';

const values = (rows: string[][]) => rows.map((chunks) => chunks.join(''));

/**
 * The TXT values at `name`. The zone's own name servers are asked first: a resolver keeps answering "no such
 * record" from its cache after the record is added, often for half an hour. When they do not have `wanted` (a
 * CNAME, or a network that only lets its own resolver out), the resolver's answer counts too.
 */
export async function lookupTxt(name: string, wanted: string, resolver: Resolver): Promise<string[]> {
  const direct = await askNameServers(name, resolver).catch((): string[] => []);
  if (direct.includes(wanted)) return direct;
  const cached = await resolver.resolveTxt(name).then(values, () => []);
  return [...new Set([...direct, ...cached])];
}

async function askNameServers(name: string, resolver: Resolver): Promise<string[]> {
  const labels = name.split('.');
  for (let i = 1; i < labels.length - 1; i++) {
    const hosts = await resolver.resolveNs(labels.slice(i).join('.')).catch(() => []);
    if (hosts.length === 0) continue;
    const addresses = (await Promise.all(hosts.slice(0, 4).map((h) => resolver.resolve4(h).catch(() => [])))).flatMap((a) => a.slice(0, 1));
    if (addresses.length === 0) return [];
    const authority = new Resolver({ timeout: 2000, tries: 1 });
    authority.setServers(addresses);
    return values(await authority.resolveTxt(name));
  }
  return [];
}
