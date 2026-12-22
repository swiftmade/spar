import { type CSSProperties, type FormEvent, useState } from 'react';
import { api, type AssetSummary, type FindingStatus, type ProjectRef, type ProjectsPage } from './api';
import { useAction, useProjectIssues, useProjects } from './queries';
import { AddDomain } from './Domains';
import { AddHost } from './Hosts';
import { ago, AssetIcon, countOf, IssueList, SeverityMeter } from './ui';

/** A project (or "Unassigned"): its assets, and one issue list across all of them. */
export function ProjectPage({ project }: { project: ProjectRef }) {
  const [status, setStatus] = useState<FindingStatus>('open');
  const summary = useProjects();
  const issues = useProjectIssues(project, status);

  const error = summary.error ?? issues.error;
  if (error) return <p className="notice bad">{error.message}</p>;
  if (!summary.data) return <div className="skeleton" />;
  const current =
    project === 'unassigned'
      ? { id: null, name: 'Unassigned', openIssues: summary.data.unassigned.openIssues, assets: summary.data.unassigned.assets }
      : summary.data.projects.find((p) => p.id === project);
  if (!current) return <p className="notice bad">This project does not exist (any more).</p>;
  const exploited = (issues.data?.issues ?? []).filter((i) => i.knownExploited).length;

  return (
    <>
      <a href="#/" className="back rise">
        ← Projects
      </a>
      <header className="repo-header rise">
        <div>
          <p className="eyebrow">{current.id === null ? 'Not in a project yet' : 'Project'}</p>
          {current.id === null ? <h1 className="display">Unassigned</h1> : <ProjectName id={current.id} name={current.name} />}
        </div>
      </header>

      <section className="repo-stats rise" style={{ '--i': 1 } as CSSProperties}>
        <div className="stat">
          <span className="stat-n">{countOf(current.openIssues)}</span>
          <span className="stat-label">open issues</span>
        </div>
        <div className={`stat ${exploited ? 'hot' : ''}`}>
          <span className="stat-n">{status === 'open' ? exploited : '–'}</span>
          <span className="stat-label">exploited in the wild</span>
        </div>
        <div className="stat wide">
          <SeverityMeter counts={current.openIssues} />
        </div>
      </section>

      <section className="section rise" style={{ '--i': 2 } as CSSProperties}>
        <div className="section-head">
          <h2 className="title">Assets</h2>
          {current.id !== null && (
            <span className="title-actions">
              <AddDomain projectId={current.id} />
              <AddHost projectId={current.id} />
              <AddAssets projectId={current.id} summary={summary.data} />
            </span>
          )}
        </div>
        {current.assets.length === 0 ? (
          <div className="panel empty">
            <p className="muted">{current.id === null ? 'Every asset is in a project.' : 'No assets yet. Add repositories, domains and servers.'}</p>
          </div>
        ) : (
          <ul className="asset-list">
            {current.assets.map((a) => (
              <AssetRow key={a.id} asset={a} projectId={current.id} />
            ))}
          </ul>
        )}
      </section>

      <IssueList
        issues={issues.data?.issues ?? null}
        status={status}
        onStatus={setStatus}
        showAsset
        emptyOpen={current.assets.length ? 'Nothing open across these assets.' : 'Add assets to see their issues here.'}
      />
    </>
  );
}

/** The project's name, renamed in place; plus Delete. */
function ProjectName({ id, name }: { id: number; name: string }) {
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(name);
  const rename = useAction(() => api.renameProject(id, value));
  const remove = useAction(() => api.deleteProject(id));
  const save = (e: FormEvent) => {
    e.preventDefault();
    rename.mutate(undefined, { onSuccess: () => setEditing(false) });
  };
  if (editing) {
    return (
      <form className="inline rename" onSubmit={save}>
        <input autoFocus value={value} onChange={(e) => setValue(e.target.value)} required maxLength={80} />
        <button className="primary" disabled={rename.isPending}>
          Save
        </button>
        <button type="button" className="ghost" onClick={() => setEditing(false)}>
          Cancel
        </button>
        {rename.error && <span className="notice bad small">{rename.error.message}</span>}
      </form>
    );
  }
  return (
    <div className="project-title">
      <h1 className="display">{name}</h1>
      <span className="title-actions">
        <button className="ghost small" onClick={() => setEditing(true)}>
          Rename
        </button>
        <button
          className="ghost danger small"
          disabled={remove.isPending}
          onClick={() => {
            if (confirm(`Delete the project "${name}"? Its assets stay in spar; any that are in no other project become unassigned.`)) {
              remove.mutate(undefined, { onSuccess: () => (location.hash = '#/') });
            }
          }}
        >
          Delete
        </button>
      </span>
    </div>
  );
}

/** Adds any asset not already in the project (an asset can be in several). */
function AddAssets({ projectId, summary }: { projectId: number; summary: ProjectsPage }) {
  const add = useAction((assetId: number) => api.addToProject(projectId, assetId));
  const inProject = new Set(summary.projects.find((p) => p.id === projectId)?.assets.map((a) => a.id));
  const candidates = [...new Map([...summary.unassigned.assets, ...summary.projects.flatMap((p) => p.assets)].map((a) => [a.id, a])).values()].filter(
    (a) => !inProject.has(a.id),
  );
  if (candidates.length === 0) return null;
  return (
    <span className="add-assets">
      <select className="add-to" value="" disabled={add.isPending} onChange={(e) => add.mutate(Number(e.target.value))}>
        <option value="" disabled>
          + Add an asset
        </option>
        {candidates.map((a) => (
          <option key={a.id} value={a.id}>
            {a.name}
          </option>
        ))}
      </select>
      {add.error && <span className="notice bad small">{add.error.message}</span>}
    </span>
  );
}

function AssetRow({ asset, projectId }: { asset: AssetSummary; projectId: number | null }) {
  const remove = useAction(() => api.removeFromProject(projectId!, asset.id));
  return (
    <li className="asset-row">
      <a className="asset-name" href={`#/assets/${asset.id}`}>
        <AssetIcon type={asset.type} />
        {asset.name}
      </a>
      <AssetStatus asset={asset} />
      <span className="muted small asset-when">{asset.lastScanAt ? `scanned ${ago(asset.lastScanAt)}` : ''}</span>
      {projectId !== null && (
        <button className="ghost small" title="Remove from this project (the asset stays in spar)" disabled={remove.isPending} onClick={() => remove.mutate()}>
          Remove
        </button>
      )}
    </li>
  );
}

/** Open issues, or why an asset is not being scanned yet. */
export function AssetStatus({ asset }: { asset: AssetSummary }) {
  if (asset.repository && !asset.repository.active) return <SetupState repo={asset.repository} />;
  if (asset.domain && !asset.domain.verified) {
    return (
      <span className="muted small">
        Waiting for verification · <a href={`#/assets/${asset.id}`}>add the TXT record</a>
      </span>
    );
  }
  if (asset.host && !asset.host.reporting) {
    return (
      <span className="muted small">
        Waiting for its agent · <a href={`#/assets/${asset.id}`}>install it</a>
      </span>
    );
  }
  if (asset.domain?.lastError) return <span className="small warn-text">{asset.domain.lastError}</span>;
  return <SeverityMeter counts={asset.openIssues} />;
}

/** A repository that is not scanning yet: why, and where to act. */
function SetupState({ repo }: { repo: NonNullable<AssetSummary['repository']> }) {
  return (
    <span className="muted small">
      {repo.setupError ? (
        <span className="warn-text">{repo.setupError}</span>
      ) : repo.setupPrUrl ? (
        <>
          Waiting for its setup PR · <a href={repo.setupPrUrl}>review ↗</a>
        </>
      ) : (
        'Being set up'
      )}
    </span>
  );
}
