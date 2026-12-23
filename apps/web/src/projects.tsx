import { type FormEvent, useState } from 'react';
import { api, type AssetSummary, type ProjectsPage } from './api';
import { AssetIcon, Dialog } from './primitives';
import { distinctAssets, useAction, useProjects } from './queries';

/** A new project: its name, and what goes in it. */
export function NewProjectDialog({ onClose }: { onClose: () => void }) {
  const projects = useProjects();
  const [name, setName] = useState('');
  const [chosen, setChosen] = useState<ReadonlySet<number>>(new Set());
  const create = useAction(() => api.createProject(name, [...chosen]));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate(undefined, {
      onSuccess: (p) => {
        onClose();
        location.hash = `#/projects/${p.id}`;
      },
    });
  };
  return (
    <Dialog title="New project" onClose={onClose}>
      <form className="decision" onSubmit={submit}>
        <label className="field">
          <span>Name</span>
          <input autoFocus placeholder="A product, client or team" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
        </label>
        {projects.data && <AssetPicker page={projects.data} assets={distinctAssets(projects.data)} chosen={chosen} onChange={setChosen} />}
        {create.error && <p className="notice bad">{create.error.message}</p>}
        <div className="dialog-actions">
          <button type="button" className="ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="primary" disabled={create.isPending || !name.trim()}>
            {create.isPending ? 'Creating…' : chosen.size > 0 ? `Create with ${count(chosen.size)}` : 'Create project'}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

/** Puts assets spar already has into a project. */
export function AddAssetsDialog({ project, onClose }: { project: { id: number; name: string; assets: AssetSummary[] }; onClose: () => void }) {
  const projects = useProjects();
  const [chosen, setChosen] = useState<ReadonlySet<number>>(new Set());
  const add = useAction(() => api.addAssetsToProject(project.id, [...chosen]));
  const inIt = new Set(project.assets.map((a) => a.id));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    add.mutate(undefined, { onSuccess: onClose });
  };
  return (
    <Dialog title={`Add assets to ${project.name}`} onClose={onClose}>
      <form className="decision" onSubmit={submit}>
        {projects.data && <AssetPicker page={projects.data} assets={distinctAssets(projects.data).filter((a) => !inIt.has(a.id))} chosen={chosen} onChange={setChosen} />}
        {add.error && <p className="notice bad">{add.error.message}</p>}
        <div className="dialog-actions">
          <button type="button" className="ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="primary" disabled={add.isPending || chosen.size === 0}>
            {add.isPending ? 'Adding…' : chosen.size > 0 ? `Add ${count(chosen.size)}` : 'Add assets'}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

export function RenameProjectDialog({ project, onClose }: { project: { id: number; name: string }; onClose: () => void }) {
  const [name, setName] = useState(project.name);
  const rename = useAction(() => api.renameProject(project.id, name));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    rename.mutate(undefined, { onSuccess: onClose });
  };
  return (
    <Dialog title="Rename project" onClose={onClose}>
      <form className="decision" onSubmit={submit}>
        <label className="field">
          <span>Name</span>
          <input autoFocus onFocus={(e) => e.target.select()} value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
        </label>
        {rename.error && <p className="notice bad">{rename.error.message}</p>}
        <div className="dialog-actions">
          <button type="button" className="ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="primary" disabled={rename.isPending || !name.trim()}>
            Rename
          </button>
        </div>
      </form>
    </Dialog>
  );
}

const count = (n: number) => (n === 1 ? '1 asset' : `${n} assets`);

/**
 * Assets to tick, those in no project first. Only servers can be in several projects: ticking another asset
 * moves it, so its row says from where, and "all" leaves it alone.
 */
function AssetPicker({ page, assets, chosen, onChange }: { page: ProjectsPage; assets: AssetSummary[]; chosen: ReadonlySet<number>; onChange: (chosen: ReadonlySet<number>) => void }) {
  const [search, setSearch] = useState('');
  const projectsOf = new Map(assets.map((a) => [a.id, page.projects.filter((p) => p.assets.some((x) => x.id === a.id)).map((p) => p.name)]));
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const shown = assets
    .filter((a) => words.every((w) => a.name.toLowerCase().includes(w)))
    .sort((a, b) => Number(projectsOf.get(a.id)!.length > 0) - Number(projectsOf.get(b.id)!.length > 0) || a.name.localeCompare(b.name));
  const moves = (a: AssetSummary) => a.type !== 'host' && projectsOf.get(a.id)!.length > 0;
  const free = shown.filter((a) => !moves(a));
  const all = free.length > 0 && free.every((a) => chosen.has(a.id));
  const set = (ids: number[], on: boolean) => {
    const next = new Set(chosen);
    for (const id of ids) on ? next.add(id) : next.delete(id);
    onChange(next);
  };
  if (assets.length === 0) return <p className="hint">spar has no other assets yet. Add them with + Add, then put them in the project.</p>;
  return (
    <fieldset className="asset-picker">
      <legend>Assets</legend>
      {assets.length > 6 && (
        <input
          type="search"
          placeholder="Search"
          aria-label="Search assets"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && e.preventDefault()}
        />
      )}
      {shown.length > 0 ? (
        <ul className="rows">
          {free.length > 1 && (
            <li>
              <label className="asset-pick">
                <input type="checkbox" checked={all} onChange={() => set(free.map((a) => a.id), !all)} />
                <span className="hint">{free.length === shown.length ? `All ${free.length}` : `All ${free.length} free to add`}</span>
              </label>
            </li>
          )}
          {shown.map((a) => (
            <li key={a.id}>
              <label className="asset-pick">
                <input type="checkbox" checked={chosen.has(a.id)} onChange={(e) => set([a.id], e.target.checked)} />
                <AssetIcon type={a.type} id={a.id} />
                <span className="asset-pick-name">{a.name}</span>
                {projectsOf.get(a.id)!.length > 0 && <span className="hint">{moves(a) && chosen.has(a.id) ? 'moves from' : 'in'} {projectsOf.get(a.id)!.join(', ')}</span>}
              </label>
            </li>
          ))}
        </ul>
      ) : (
        <p className="hint">No asset matches.</p>
      )}
    </fieldset>
  );
}
