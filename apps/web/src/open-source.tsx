import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { api, type OpenSourcePackage } from './api';
import { PageHeader } from './pages';
import { Section } from './primitives';
import { useUrlSearch } from './url-state';

/** Tools that do much of spar's work. They are not in the image: each is downloaded where it runs. */
const TOOLS: Array<[name: string, does: string, license: string, url: string]> = [
  ['Trivy', 'Finds vulnerable packages and risky infrastructure settings in repositories', 'Apache-2.0', 'https://github.com/aquasecurity/trivy'],
  ['Opengrep', 'Finds unsafe code in repositories, with spar’s own rules', 'LGPL-2.1', 'https://github.com/opengrep/opengrep'],
  ['Gitleaks', 'Finds passwords and keys in repositories', 'MIT', 'https://github.com/gitleaks/gitleaks'],
  ['Nuclei', 'Runs the pentests, with its community’s templates', 'MIT', 'https://github.com/projectdiscovery/nuclei'],
];

export function OpenSourcePage() {
  const query = useQuery({ queryKey: ['open-source'], queryFn: api.openSource, staleTime: Infinity, retry: false });
  const [search, setSearch] = useUrlSearch();
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const shown = query.data?.filter((p) => words.every((w) => `${p.name} ${p.license}`.toLowerCase().includes(w)));
  return (
    <div className="page narrow">
      <PageHeader crumb={<a href="#/settings">Settings</a>} title="Open source licenses" sub="spar is built on the work of these projects." />
      <Section title="Security tools" hint="Trivy, Opengrep and Gitleaks run in GitHub Actions. spar downloads Nuclei for the first pentest.">
        <ul className="rows">
          {TOOLS.map(([name, does, license, url]) => (
            <li key={name} className="oss-row">
              <span>
                <a href={url} target="_blank" rel="noreferrer">
                  {name}
                </a>
                <span className="hint">{does}</span>
              </span>
              <span className="hint">{license}</span>
            </li>
          ))}
        </ul>
      </Section>
      <Section title="Inside spar" hint={query.data && `${query.data.length} packages. Select one to read its license.`}>
        {query.error && <p className="notice">{query.error.message}</p>}
        {query.isPending && <div className="loading" />}
        {shown && (
          <>
            <input type="search" className="oss-search" placeholder="Search by name or license" aria-label="Search packages" value={search} onChange={(e) => setSearch(e.target.value)} />
            {shown.length > 0 ? (
              <ul className="rows">
                {shown.map((p) => (
                  <Package key={`${p.name}@${p.version}`} package={p} />
                ))}
              </ul>
            ) : (
              <p className="hint">No package matches.</p>
            )}
          </>
        )}
      </Section>
      <p className="hint">spar’s Docker image also contains Node.js and Debian packages. Their licenses are inside the image, in /usr/local/LICENSE and /usr/share/doc.</p>
    </div>
  );
}

function Package({ package: p }: { package: OpenSourcePackage }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <details onToggle={(e) => setOpen(e.currentTarget.open)}>
        <summary className="oss-row">
          <span>
            {p.name} <span className="hint">{p.version}</span>
          </span>
          <span className="hint">{p.license}</span>
        </summary>
        {open && (
          <div className="oss-text">
            <a href={p.url} target="_blank" rel="noreferrer">
              {p.url.replace(/^https?:\/\//, '')}
            </a>
            {p.text ? <pre>{p.text}</pre> : <p className="hint">This package states its license but comes without the full text.</p>}
          </div>
        )}
      </details>
    </li>
  );
}
