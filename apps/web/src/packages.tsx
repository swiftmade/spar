import { api, type Package } from './api';
import { ago } from './health';
import { Section } from './primitives';
import { distinctAssets, useAction, usePackages, useProjects, useReleases } from './queries';
import { useUrlSearch, useUrlState } from './url-state';

const SHOWN = 200;
const UNKNOWN = 'Unknown';
const licenseOf = (p: Package) => p.licenses?.join(p.type === 'gomod' ? ' and ' : ' or ') || UNKNOWN;

/** The Packages tab: what the repository is made of now, and the SBOM kept for each release. */
export function PackagesTab({ assetId }: { assetId: number }) {
  return (
    <>
      <Releases assetId={assetId} />
      <Packages assetId={assetId} />
    </>
  );
}

const STATUS = { listed: 'not scanned', pending: 'waiting to be scanned', scanning: 'scanning', ready: '', failed: 'no SBOM' } as const;

function Releases({ assetId }: { assetId: number }) {
  const query = useReleases(assetId);
  const scan = useAction((id: number) => api.scanRelease(assetId, id));
  if (!query.data?.length) return null;
  return (
    <Section title="Releases" hint="spar scans the code of each new GitHub release and keeps its SBOM, which doesn’t change afterwards. Pre-releases are left out.">
      <ul className="rows releases">
        {query.data.map((r) => (
          <li key={r.id}>
            <span className="release-tag">{r.tag}</span>
            <span className="hint">
              released {ago(r.publishedAt)}
              {STATUS[r.status] && ` · ${STATUS[r.status]}`}
              {r.note && `: ${r.note}`}
            </span>
            {r.status === 'ready' ? (
              <a className="button secondary small" href={`/api/assets/${assetId}/releases/${r.id}/sbom`} title="CycloneDX 1.6, JSON">
                Download SBOM
              </a>
            ) : r.status === 'scanning' || r.status === 'pending' ? (
              <span className="spinner" />
            ) : (
              <button className="secondary small" disabled={scan.isPending} onClick={() => scan.mutate(r.id)}>
                {r.status === 'failed' ? 'Try again' : 'Scan'}
              </button>
            )}
          </li>
        ))}
      </ul>
      {scan.error && <p className="notice bad">{scan.error.message}</p>}
    </Section>
  );
}

/** Every package in a repository's lockfiles with its license, and the same list as an SBOM to hand over. */
function Packages({ assetId }: { assetId: number }) {
  const query = usePackages(assetId);
  const projects = useProjects();
  const notAffected = projects.data ? (distinctAssets(projects.data).find((a) => a.id === assetId)?.notAffected ?? 0) : 0;
  const [search, setSearch] = useUrlSearch();
  const [chosenLicense, setLicense] = useUrlState('license');
  if (query.error) return <p className="notice bad">{query.error.message}</p>;
  if (!query.data) return <div className="rows loading" />;
  if (query.data.length === 0) return <div className="empty">No packages yet. They come with the first scan that finds a lockfile.</div>;

  const counts = new Map<string, number>();
  for (const p of query.data) counts.set(licenseOf(p), (counts.get(licenseOf(p)) ?? 0) + 1);
  const byLicense = [...counts].sort(([, a], [, b]) => b - a);
  const license = counts.has(chosenLicense) ? chosenLicense : null;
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
        <div className="actions">
          {notAffected > 0 && (
            <a className="button secondary small" href={`/api/assets/${assetId}/vex`} title={`Which vulnerabilities don’t affect it, and why (${notAffected}). CycloneDX 1.6, JSON`}>
              Download VEX
            </a>
          )}
          <a className="button secondary small" href={`/api/assets/${assetId}/sbom`} title="CycloneDX 1.6, JSON">
            Download SBOM
          </a>
        </div>
      }
    >
      <div className="package-filters">
        <input type="search" placeholder="Find a package" aria-label="Find a package" value={search} onChange={(e) => setSearch(e.target.value)} />
        <select className="filter-select" value={license ?? ''} onChange={(e) => setLicense(e.target.value)} aria-label="Filter by license">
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
                  {p.dev && <span className="hint"> development only</span>}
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
