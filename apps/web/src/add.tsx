import { type FormEvent, type ReactNode, useState } from 'react';
import { api, type AssetType } from './api';
import { AssetIcon, Dialog } from './primitives';
import { useAction, useGitHub, useProjects } from './queries';
import { freshKeys } from './shown-keys';

type Kind = Extract<AssetType, 'repository' | 'domain' | 'host'>;

const KINDS: Array<{ kind: Kind; title: string; text: string }> = [
  { kind: 'repository', title: 'Repositories', text: 'Dependencies, code and leaked secrets, scanned in your GitHub Actions.' },
  { kind: 'domain', title: 'Domain', text: 'Headers, TLS, DNS and exposed files, checked from outside.' },
  { kind: 'host', title: 'Server', text: 'What runs and listens on a Linux server, reported by spar’s Server Agent.' },
];

/** The one way to add anything: pick what, give the one thing spar needs, then finish on its Setup tab. */
export function AddDialog({ onClose, projectId, initial = null }: { onClose: () => void; projectId?: number; initial?: Kind | null }) {
  const [kind, setKind] = useState<Kind | null>(initial);
  const done = (id: number) => {
    onClose();
    location.hash = `#/assets/${id}/setup`;
  };
  return (
    <Dialog title={kind ? `Add ${KINDS.find((k) => k.kind === kind)!.title.toLowerCase()}` : 'Add to spar'} onClose={onClose}>
      {!kind ? (
        <ul className="choices">
          {KINDS.map((k) => (
            <li key={k.kind}>
              <button className="choice" onClick={() => setKind(k.kind)}>
                <AssetIcon type={k.kind} size={20} />
                <span>
                  <strong>{k.title}</strong>
                  <span className="hint">{k.text}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <>
          {kind === 'repository' && <AddRepositories />}
          {kind === 'domain' && <NamedAsset kind="domain" projectId={projectId} onDone={done} />}
          {kind === 'host' && <NamedAsset kind="host" projectId={projectId} onDone={done} />}
          <button className="ghost small back" onClick={() => setKind(null)}>
            ← Something else
          </button>
        </>
      )}
    </Dialog>
  );
}

export function AddRepositories() {
  const github = useGitHub();
  if (!github.data) return <div className="loading" />;
  if (!github.data.app) return <GitHubConnect />;
  const installs = github.data.installations;
  return (
    <div className="step">
      <p>Choose repositories on GitHub. They appear in spar within a minute, and spar opens a pull request with its workflow in each.</p>
      {installs.length === 0 ? (
        <a className="button primary" href={github.data.app.installUrl}>
          Install the GitHub App ↗
        </a>
      ) : (
        installs.map((i) => (
          <a key={i.id} className="button primary" href={i.settingsUrl}>
            Choose repositories in {i.account} ↗
          </a>
        ))
      )}
    </div>
  );
}

/** Connecting GitHub: spar creates a private GitHub App for this server through GitHub's manifest flow. */
export function GitHubConnect() {
  const [org, setOrg] = useState('');
  const connect = useAction(async () => {
    const { action, manifest } = await api.manifest(org.trim() || undefined);
    // The manifest flow is a form POST from the browser to github.com.
    const form = Object.assign(document.createElement('form'), { method: 'post', action });
    form.append(Object.assign(document.createElement('input'), { type: 'hidden', name: 'manifest', value: manifest }));
    document.body.append(form);
    form.submit();
  }, 'github');
  const submit = (e: FormEvent) => {
    e.preventDefault();
    connect.mutate();
  };
  return (
    <form className="step" onSubmit={submit}>
      <p>spar creates a private GitHub App for this server; you confirm it on GitHub, then choose repositories.</p>
      <label className="field">
        <span>Organization (empty for your personal account)</span>
        <input placeholder="acme" value={org} onChange={(e) => setOrg(e.target.value)} />
      </label>
      <button className="primary" disabled={connect.isPending}>
        {connect.isPending ? 'Opening GitHub…' : 'Connect GitHub →'}
      </button>
      {connect.error && <p className="notice bad">{connect.error.message}</p>}
    </form>
  );
}

/** Domains and servers need a name and, optionally, a project. The rest happens on their Setup tab. */
function NamedAsset({ kind, projectId, onDone }: { kind: 'domain' | 'host'; projectId?: number; onDone: (id: number) => void }) {
  const projects = useProjects();
  const [name, setName] = useState('');
  const [project, setProject] = useState<number | ''>(projectId ?? '');
  const add = useAction(async () => {
    const p = project === '' ? undefined : project;
    if (kind === 'domain') return (await api.addDomain(name, p)).id;
    const { id, key, server } = await api.addHost(name, p);
    freshKeys.set(id, { key, server });
    return id;
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    add.mutate(undefined, { onSuccess: onDone });
  };
  const next: ReactNode =
    kind === 'domain' ? 'Next, you add a DNS record that proves the domain is yours.' : 'Next, spar shows a command to install the Server Agent on it.';
  return (
    <form className="step" onSubmit={submit}>
      <label className="field">
        <span>{kind === 'domain' ? 'Domain' : 'Name'}</span>
        <input autoFocus placeholder={kind === 'domain' ? 'app.example.com' : 'web-1'} value={name} onChange={(e) => setName(e.target.value)} required maxLength={kind === 'domain' ? 300 : 120} />
      </label>
      {projects.data && projects.data.projects.length > 0 && (
        <label className="field">
          <span>Project</span>
          <select value={project} onChange={(e) => setProject(e.target.value === '' ? '' : Number(e.target.value))}>
            <option value="">None for now</option>
            {projects.data.projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
      )}
      <p className="hint">{next}</p>
      <button className="primary" disabled={add.isPending}>
        Add
      </button>
      {add.error && <p className="notice bad">{add.error.message}</p>}
    </form>
  );
}
