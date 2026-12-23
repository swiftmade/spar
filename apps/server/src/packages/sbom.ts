import { createHash } from 'node:crypto';
import licenseIds from 'spdx-license-ids/index.json' with { type: 'json' };
import deprecatedIds from 'spdx-license-ids/deprecated.json' with { type: 'json' };
import { osvEcosystem } from '../advisories/ecosystems.js';
import { parseSpdx } from '../licenses/spdx.js';

export interface SbomPackage {
  type: string;
  target: string;
  name: string;
  version: string;
  direct: boolean;
  /** Only used to build or test: left out, since an SBOM says what ships. */
  dev?: boolean;
  purl: string | null;
  licenses: string[] | null;
}

export interface SbomRepository {
  name: string;
  url: string;
  /** The commit its package list was read from. */
  commit: string | null;
  /** Null: never scanned, so its packages are not known. */
  packages: SbomPackage[] | null;
}

export const TOOLS = { components: [{ type: 'application', name: 'spar' }] };

/** A UUID (version 8: made our own way) that is the same for the same text. */
export function uuidOf(text: string): string {
  const h = createHash('sha256').update(text).digest('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-8${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

const IDS = new Set<string>([...licenseIds, ...deprecatedIds]);

/** CycloneDX takes a list of licenses, or exactly one SPDX expression. */
function licensesOf(p: SbomPackage) {
  const list = p.licenses ?? [];
  const compound = (l: string) => !IDS.has(l) && parseSpdx(l) !== null;
  if (list.some(compound) && list.every((l) => IDS.has(l) || compound(l))) {
    return [{ expression: list.length === 1 ? list[0] : list.map((l) => `(${l})`).join(osvEcosystem(p.type) === 'Go' ? ' AND ' : ' OR ') }];
  }
  return list.map((l) => ({ license: IDS.has(l) ? { id: l } : { name: l } }));
}

export const refOf = (p: SbomPackage) => p.purl ?? `${p.type}:${p.name}@${p.version}`;

/**
 * A CycloneDX 1.6 SBOM of one repository, or of a project's repositories. Each package is listed once, with the
 * lockfiles it is in. spar knows which packages a repository uses directly, not what those bring in, so the
 * dependency graph is declared incomplete; so is a repository that was never scanned.
 *
 * The serial number comes from the contents, so a VEX made separately can point into the same SBOM (vex.ts).
 */
export function buildSbom(subject: { name: string; repository?: SbomRepository; /** The tag, for the SBOM of a release. */ release?: string }, repositories: SbomRepository[], now = new Date()) {
  const single = subject.repository;
  const application = (r: SbomRepository) => ({
    type: 'application',
    'bom-ref': `repository:${r.name}`,
    name: r.name,
    ...(r.commit ? { version: r.commit } : {}),
    externalReferences: [{ type: 'vcs', url: r.url }],
  });
  const released = subject.release && { version: subject.release, ...(single?.commit ? { properties: [{ name: 'spar:commit', value: single.commit }] } : {}) };
  const root = single ? { ...application(single), ...released } : { type: 'application', 'bom-ref': `project:${subject.name}`, name: subject.name };

  const components = new Map<string, { package: SbomPackage; locations: Set<string> }>();
  for (const r of repositories) {
    for (const p of r.packages ?? []) {
      if (p.dev) continue;
      const ref = refOf(p);
      const entry = components.get(ref) ?? { package: p, locations: new Set<string>() };
      entry.locations.add(single ? p.target : `${r.name}/${p.target}`);
      if (!entry.package.licenses?.length && p.licenses?.length) entry.package = p;
      components.set(ref, entry);
    }
  }
  const unscanned = repositories.filter((r) => !r.packages).map((r) => `repository:${r.name}`);
  const scanned = repositories.filter((r) => r.packages).map((r) => `repository:${r.name}`);
  const contents = {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: { tools: TOOLS, component: root },
    components: [
      ...(single ? [] : repositories.map(application)),
      ...[...components].sort(([a], [b]) => (a < b ? -1 : 1)).map(([ref, { package: p, locations }]) => {
        const licenses = licensesOf(p);
        return {
          type: 'library',
          'bom-ref': ref,
          name: p.name,
          version: p.version,
          ...(p.purl ? { purl: p.purl } : {}),
          ...(licenses.length ? { licenses } : {}),
          evidence: { occurrences: [...locations].sort().map((location) => ({ location })) },
        };
      }),
    ],
    dependencies: [
      ...(single ? [] : [{ ref: root['bom-ref'], dependsOn: repositories.map((r) => `repository:${r.name}`) }]),
      ...repositories.filter((r) => r.packages).map((r) => ({ ref: `repository:${r.name}`, dependsOn: [...new Set(r.packages!.filter((p) => p.direct && !p.dev).map(refOf))].sort() })),
    ],
    compositions: [
      ...(scanned.length ? [{ aggregate: 'incomplete', dependencies: scanned }] : []),
      ...(unscanned.length ? [{ aggregate: 'unknown', assemblies: unscanned, dependencies: unscanned }] : []),
    ],
  };
  return { ...contents, serialNumber: `urn:uuid:${uuidOf(JSON.stringify(contents))}`, metadata: { timestamp: now.toISOString(), ...contents.metadata } };
}

export type Sbom = ReturnType<typeof buildSbom>;
