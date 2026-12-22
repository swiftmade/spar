import { type CSSProperties, type FormEvent, useEffect, useState } from 'react';
import { api, type AssetSummary, type ProjectsPage, type Severity } from './api';
import { AddDomain } from './Domains';
import { AddHost } from './Hosts';
import { AssetStatus } from './ProjectPage';
import { useAction, useGitHub, useProjects } from './queries';
import { ago, AssetIcon, countOf, SEVERITIES, SeverityMeter } from './ui';

/** The home screen: the organization's posture, its projects, and assets not yet in a project. */
export function Dashboard() {
  const [flash] = useState(() => new URLSearchParams(location.search).get('github_error'));
  useEffect(() => {
    if (flash) history.replaceState(null, '', '/');
  }, [flash]);
  // Repositories change on GitHub (setup PRs merged, scans landing): keep looking while any is still setting up.
  const projects = useProjects((q) => {
    const all = q.state.data ? [...q.state.data.unassigned.assets, ...q.state.data.projects.flatMap((p) => p.assets)] : [];
    return all.some((a) => a.repository && !a.repository.active) ? 10_000 : false;
  });
  const github = useGitHub();

  const error = projects.error ?? github.error;
  if (!projects.data || !github.data) {
    return error ? <p className="notice bad">Could not load: {error.message}</p> : <div className="skeleton" />;
  }
  const page = projects.data;
  const assetCount = page.unassigned.assets.length + new Set(page.projects.flatMap((p) => p.assets.map((a) => a.id))).size;

  return (
    <>
      {flash && <p className="notice bad rise">{flash}</p>}
      {!github.data.app && assetCount === 0 ? (
        <Onboarding />
      ) : (
        <>
          <Posture page={page} assetCount={assetCount} />
          <section className="section">
            <div className="section-head">
              <h2 className="title">Projects</h2>
              <span className="title-actions">
                <AddDomain />
                <AddHost />
                <NewProject onCreated={(id) => (location.hash = `#/projects/${id}`)} />
              </span>
            </div>
            {page.projects.length === 0 ? (
              <div className="panel empty rise">
                <p>
                  <strong>Group your assets into projects</strong>
                  <br />
                  <span className="muted">
                    A project is what a team cares about: a product or service, with its repositories, domains and servers.
                  </span>
                </p>
              </div>
            ) : (
              <ul className="project-grid">
                {page.projects.map((p, i) => (
                  <li key={p.id} className="project-card rise" style={{ '--i': i } as CSSProperties}>
                    <a href={`#/projects/${p.id}`} className="project-link">
                      <span className="project-head">
                        <span className="project-name">{p.name}</span>
                        <span className="project-count">{countOf(p.openIssues)}</span>
                      </span>
                      <SeverityMeter counts={p.openIssues} />
                      <span className="project-assets">
                        {p.assets.length === 0 ? (
                          <span className="muted small">No assets yet</span>
                        ) : (
                          p.assets.slice(0, 6).map((a) => (
                            <span key={a.id} className="asset-chip" title={a.name}>
                              <AssetIcon type={a.type} />
                              {shortName(a)}
                            </span>
                          ))
                        )}
                        {p.assets.length > 6 && <span className="muted small">+{p.assets.length - 6}</span>}
                      </span>
                    </a>
                  </li>
                ))}
              </ul>
            )}
          </section>
          {page.unassigned.assets.length > 0 && <Unassigned page={page} />}
        </>
      )}
    </>
  );
}

const shortName = (a: AssetSummary) => (a.type === 'repository' ? a.name.split('/').pop()! : a.name);

/** The whole organization at a glance: open issues by severity, each counted once. */
function Posture({ page, assetCount }: { page: ProjectsPage; assetCount: number }) {
  const scans = [...page.unassigned.assets, ...page.projects.flatMap((p) => p.assets)]
    .map((a) => a.lastScanAt)
    .filter((d): d is string => !!d)
    .sort();
  const latest = scans.at(-1);
  return (
    <section className="posture rise">
      <div className="posture-lead">
        <p className="eyebrow">Open issues</p>
        <p className="big-number">{countOf(page.total)}</p>
        <p className="muted small">
          across {assetCount} {assetCount === 1 ? 'asset' : 'assets'} in {page.projects.length} {page.projects.length === 1 ? 'project' : 'projects'}
          {latest && ` · last scan ${ago(latest)}`}
        </p>
      </div>
      <div className="posture-severities">
        {SEVERITIES.filter((s): s is Exclude<Severity, 'info'> => s !== 'info').map((s, i) => (
          <div key={s} className={`sev-stat ${s} ${page.total[s] ? '' : 'zero'} rise`} style={{ '--i': i + 1 } as CSSProperties}>
            <span className="sev-stat-n">{page.total[s] ?? 0}</span>
            <span className="sev-stat-label">{s}</span>
          </div>
        ))}
      </div>
    </section>
  );
}

function NewProject({ onCreated }: { onCreated: (id: number) => void }) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState('');
  const create = useAction(() => api.createProject(name));
  if (!open) {
    return (
      <button className="ghost small" onClick={() => setOpen(true)}>
        + New project
      </button>
    );
  }
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate(undefined, { onSuccess: (p) => onCreated(p.id) });
  };
  return (
    <form className="inline new-project" onSubmit={submit}>
      <input autoFocus placeholder="e.g. Checkout service" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
      <button className="primary" disabled={create.isPending}>
        Create
      </button>
      <button type="button" className="ghost" onClick={() => setOpen(false)}>
        Cancel
      </button>
      {create.error && <span className="notice bad small">{create.error.message}</span>}
    </form>
  );
}

/** Assets in no project: the inbox, with one-step filing. */
function Unassigned({ page }: { page: ProjectsPage }) {
  return (
    <section className="section rise">
      <div className="section-head">
        <h2 className="title">
          Unassigned <span className="muted small">· {page.unassigned.assets.length}</span>
        </h2>
        <a href="#/projects/unassigned" className="small">
          Their issues →
        </a>
      </div>
      <ul className="asset-list">
        {page.unassigned.assets.map((a) => (
          <UnassignedRow key={a.id} asset={a} projects={page.projects} />
        ))}
      </ul>
    </section>
  );
}

function UnassignedRow({ asset, projects }: { asset: AssetSummary; projects: ProjectsPage['projects'] }) {
  const move = useAction((projectId: number) => api.addToProject(projectId, asset.id));
  return (
    <li className="asset-row">
      <a className="asset-name" href={`#/assets/${asset.id}`}>
        <AssetIcon type={asset.type} />
        {asset.name}
      </a>
      <AssetStatus asset={asset} />
      <span className="muted small asset-when">{asset.lastScanAt ? `scanned ${ago(asset.lastScanAt)}` : ''}</span>
      {projects.length > 0 ? (
        <select
          className="add-to"
          value=""
          disabled={move.isPending}
          onChange={(e) => move.mutate(Number(e.target.value))}
        >
          <option value="" disabled>
            Move to…
          </option>
          {projects.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      ) : (
        <span />
      )}
      {move.error && <span className="notice bad small">{move.error.message}</span>}
    </li>
  );
}

/** Before GitHub is connected: the three steps to a scanned repository, and the first one to take. */
function Onboarding() {
  const [org, setOrg] = useState('');
  const connect = useAction(async () => {
    const { action, manifest } = await api.manifest(org.trim() || undefined);
      // GitHub's manifest flow is a form POST from the browser to github.com.
      const form = Object.assign(document.createElement('form'), { method: 'post', action });
      form.append(Object.assign(document.createElement('input'), { type: 'hidden', name: 'manifest', value: manifest }));
    document.body.append(form);
    form.submit();
  }, 'github');
  const createApp = (e: FormEvent) => {
    e.preventDefault();
    connect.mutate();
  };
  const steps = [
    ['Connect GitHub', 'spar creates a private GitHub App for this server. You confirm it on GitHub.'],
    ['Pick repositories', 'GitHub asks where to install it. Choose what spar should watch.'],
    ['Merge one PR each', 'spar proposes its workflow. Once merged, every push is scanned.'],
  ];
  return (
    <section className="onboarding rise">
      <div className="onboarding-copy">
        <p className="eyebrow">Get started</p>
        <h1 className="display">
          Three steps to your <em>first scan.</em>
        </h1>
        <ol className="steps">
          {steps.map(([title, text], i) => (
            <li key={title} className="rise" style={{ '--i': i + 1 } as CSSProperties}>
              <span className="step-n">{i + 1}</span>
              <span>
                <strong>{title}</strong>
                <span className="muted">{text}</span>
              </span>
            </li>
          ))}
        </ol>
      </div>
      <form className="panel connect" onSubmit={createApp}>
        <h2 className="title">Connect GitHub</h2>
        <label>
          Organization that owns your repositories
          <input placeholder="acme" value={org} onChange={(e) => setOrg(e.target.value)} />
          <small>The App is private, so it can only be installed on the account that creates it. Leave empty for your personal account.</small>
        </label>
        {connect.error && <p className="notice bad">{connect.error.message}</p>}
        <button className="primary wide" disabled={connect.isPending}>
          {connect.isPending ? 'Opening GitHub…' : 'Connect GitHub →'}
        </button>
      </form>
      <p className="muted small onboarding-alt">
        Or start with a live site (spar checks it from outside) or a server (spar-agent reports from inside). <AddDomain /> <AddHost />
      </p>
    </section>
  );
}
