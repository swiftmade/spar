import { useState } from 'react';
import type { Package } from './api';
import { Section } from './primitives';
import { usePackages } from './queries';

const SHOWN = 200;
const UNKNOWN = 'Unknown';
const licenseOf = (p: Package) => p.licenses?.join(p.type === 'gomod' ? ' and ' : ' or ') || UNKNOWN;

/** Every package in a repository's lockfiles with its license, and the same list as an SBOM to hand over. */
export function Packages({ assetId }: { assetId: number }) {
  const query = usePackages(assetId);
  const [search, setSearch] = useState('');
  const [license, setLicense] = useState<string | null>(null);
  if (query.error) return <p className="notice bad">{query.error.message}</p>;
  if (!query.data) return <div className="rows loading" />;
  if (query.data.length === 0) return <div className="empty">No packages yet. They come with the first scan that finds a lockfile.</div>;

  const counts = new Map<string, number>();
  for (const p of query.data) counts.set(licenseOf(p), (counts.get(licenseOf(p)) ?? 0) + 1);
  const byLicense = [...counts].sort(([, a], [, b]) => b - a);
  const term = search.trim().toLowerCase();
  const matching = query.data.filter((p) => (!license || licenseOf(p) === license) && (!term || p.name.toLowerCase().includes(term)));
  // What needs a decision comes first; the server already sorted by name.
  const rows = [...matching.filter((p) => p.copyleft), ...matching.filter((p) => !p.copyleft)];
  const targets = new Set(query.data.map((p) => p.target));

  return (
    <Section
      title={`${query.data.length} ${query.data.length === 1 ? 'package' : 'packages'}`}
      hint="From the lockfiles in the latest scan. Licenses come from the lockfile, or from deps.dev when it doesn’t say."
      action={
        <a className="button secondary small" href={`/api/assets/${assetId}/sbom`} title="CycloneDX 1.6, JSON">
          Download SBOM
        </a>
      }
    >
      <div className="package-filters">
        <input type="search" placeholder="Find a package" aria-label="Find a package" value={search} onChange={(e) => setSearch(e.target.value)} />
        <select className="filter-select" value={license ?? ''} onChange={(e) => setLicense(e.target.value || null)} aria-label="Filter by license">
          <option value="">All licenses</option>
          {byLicense.map(([l, count]) => (
            <option key={l} value={l}>
              {l.length > 50 ? `${l.slice(0, 50)}…` : l} ({count})
            </option>
          ))}
        </select>
      </div>
      {rows.length === 0 ? (
        <p className="hint">No matching packages.</p>
      ) : (
        <table className="table packages">
          <thead>
            <tr>
              <th>Package</th>
              <th>Version</th>
              <th>License</th>
              {targets.size > 1 && <th>In</th>}
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, SHOWN).map((p) => (
              <tr key={p.id}>
                <td>
                  {p.name}
                  {p.direct && <span className="hint"> direct</span>}
                </td>
                <td className="mono">{p.version}</td>
                <td className={p.licenses ? undefined : 'hint'}>
                  {licenseOf(p)}
                  {p.copyleft && <span className="tag"> copyleft</span>}
                </td>
                {targets.size > 1 && <td className="hint">{p.target}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {rows.length > SHOWN && <p className="hint">Showing {SHOWN} of {rows.length}. Search to narrow it down; the SBOM has all of them.</p>}
    </Section>
  );
}
