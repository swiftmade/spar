import type { Justification } from '../db/schema.js';
import { type Sbom, TOOLS, uuidOf } from './sbom.js';

/** One vulnerability in one package of one repository, open or ignored. */
export interface VexFinding {
  /** The package's bom-ref in the SBOM. */
  ref: string;
  repository: string;
  vulnerabilityId: string;
  /** Null unless someone said it does not affect the repository. */
  justification: Justification | null;
  reason: string | null;
  at: Date | null;
}

const distinct = <T>(items: T[]): T[] => [...new Set(items)];

/**
 * A CycloneDX VEX: the vulnerabilities in an SBOM's packages that do not affect the software, and why. It
 * points into that SBOM by its serial number, which is how trivy knows what it is about.
 *
 * The SBOM lists a package once however many places it is in, so a statement about it covers all of them: it is
 * made only when it was made for every place that has the vulnerability. Open vulnerabilities and accepted
 * risks are left out, since "not affected" is not true of them.
 */
export function buildVex(sbom: Sbom, findings: VexFinding[], now = new Date()) {
  const bomLink = `urn:cdx:${sbom.serialNumber.replace('urn:uuid:', '')}/${sbom.version}`;
  const vulnerabilities = [...Map.groupBy(findings, (f) => `${f.vulnerabilityId}\0${f.ref}`).values()]
    .filter((places) => places.every((f) => f.justification))
    .map((places) => {
      const [first] = places;
      const justifications = distinct(places.map((f) => f.justification!));
      const reasons = distinct(places.map((f) => f.reason ?? ''));
      const times = places.map((f) => f.at?.getTime()).filter((t) => t !== undefined);
      return {
        'bom-ref': `${first.vulnerabilityId}:${first.ref}`,
        id: first.vulnerabilityId,
        analysis: {
          state: 'not_affected',
          // Places that differ have no single justification; the detail then says each.
          ...(justifications.length === 1 ? { justification: justifications[0] } : {}),
          detail: reasons.length === 1 ? reasons[0] : distinct(places.map((f) => `${f.repository}: ${f.reason ?? ''}`)).join('\n'),
          ...(times.length ? { firstIssued: new Date(Math.min(...times)).toISOString(), lastUpdated: new Date(Math.max(...times)).toISOString() } : {}),
        },
        affects: [{ ref: `${bomLink}#${encodeURIComponent(first.ref)}` }],
      };
    })
    .sort((a, b) => (a['bom-ref'] < b['bom-ref'] ? -1 : 1));
  const contents = {
    $schema: sbom.$schema,
    bomFormat: sbom.bomFormat,
    specVersion: sbom.specVersion,
    version: 1,
    metadata: { tools: TOOLS, component: sbom.metadata.component },
    vulnerabilities,
  };
  return { ...contents, serialNumber: `urn:uuid:${uuidOf(JSON.stringify(contents))}`, metadata: { timestamp: now.toISOString(), ...contents.metadata } };
}
