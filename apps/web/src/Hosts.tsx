import { type FormEvent, useState } from 'react';
import { api, type AssetPage, type HostFacts, type MaintenanceWindow } from './api';
import { useAction } from './queries';
import { ago } from './ui';

/**
 * Keys of hosts added in this browser tab. spar keeps only a key's hash, so the install command with the
 * key can be shown once: right after adding the host (or making a new key), until the page is reloaded.
 */
const freshKeys = new Map<number, { key: string; server: string }>();

export function AddHost({ projectId }: { projectId?: number }) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState('');
  const add = useAction(() => api.addHost(name, projectId));
  if (!open) {
    return (
      <button className="ghost small" onClick={() => setOpen(true)}>
        + Add a server
      </button>
    );
  }
  const submit = (e: FormEvent) => {
    e.preventDefault();
    add.mutate(undefined, {
      onSuccess: ({ id, key, server }) => {
        freshKeys.set(id, { key, server });
        location.hash = `#/assets/${id}`;
      },
    });
  };
  return (
    <form className="inline new-project" onSubmit={submit}>
      <input autoFocus placeholder="e.g. web-1" value={name} onChange={(e) => setName(e.target.value)} required maxLength={120} />
      <button className="primary" disabled={add.isPending}>
        Add
      </button>
      <button type="button" className="ghost" onClick={() => setOpen(false)}>
        Cancel
      </button>
      {add.error && <span className="notice bad small">{add.error.message}</span>}
    </form>
  );
}

const installCommand = ({ key, server }: { key: string; server: string }) =>
  `curl -fsSL https://raw.githubusercontent.com/swiftmade/spar-agent/main/install.sh | sudo SPAR_SERVER=${server} SPAR_AGENT_KEY=${key} sh`;

/** How to install the agent: the command with the key while it is known, otherwise a way to get a new key. */
export function InstallAgent({ assetId, reinstall = false }: { assetId: number; reinstall?: boolean }) {
  const [fresh, setFresh] = useState(() => freshKeys.get(assetId) ?? null);
  const rotate = useAction(() => api.rotateHostKey(assetId));
  const remove = useAction(() => api.removeHost(assetId));
  const [copied, setCopied] = useState(false);
  return (
    <section className="panel verify rise">
      <p className="eyebrow">{reinstall ? 'Reinstall the agent' : 'Install the agent'}</p>
      <h3 className="card-title">{reinstall ? 'A new key for this server' : 'Run this on the server, as root'}</h3>
      <p className="muted small">
        spar-agent reports what listens, which runtimes run, how SSH, the firewall and Docker are set up, pending updates and vulnerable
        OS packages, once a day. It only connects out to spar: it opens no port and scans nothing.
      </p>
      {fresh ? (
        <>
          <div className="command">
            <pre>{installCommand(fresh)}</pre>
            <button
              className="ghost small"
              onClick={() =>
                void navigator.clipboard.writeText(installCommand(fresh)).then(() => {
                  setCopied(true);
                  setTimeout(() => setCopied(false), 1500);
                })
              }
            >
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <p className="small warn-text">The command contains this server's key. spar shows it only now: keep it out of chats and tickets.</p>
        </>
      ) : (
        <p className="small muted">
          The key was shown when the server was added. Make a new one to see the command again; the old key stops working.
        </p>
      )}
      <div className="title-actions">
        {!fresh && (
          <button
            className="primary"
            disabled={rotate.isPending}
            onClick={() =>
              rotate.mutate(undefined, {
                onSuccess: (k) => {
                  freshKeys.set(assetId, k);
                  setFresh(k);
                },
              })
            }
          >
            Make a new key
          </button>
        )}
        {!reinstall && (
          <button className="ghost danger small" disabled={remove.isPending} onClick={() => remove.mutate(undefined, { onSuccess: () => (location.hash = '#/') })}>
            Remove server
          </button>
        )}
      </div>
      {(rotate.error ?? remove.error) && <p className="notice bad small">{(rotate.error ?? remove.error)!.message}</p>}
    </section>
  );
}

const STALE_MS = 3 * 24 * 60 * 60 * 1000;

/** Under the host's name: when it last reported, and a warning when it stopped. */
export function HostState({ host }: { host: NonNullable<AssetPage['host']> }) {
  if (!host.lastReportAt || !host.facts) return <p className="muted small">Waiting for the agent's first report.</p>;
  const stale = Date.now() - new Date(host.lastReportAt).getTime() > STALE_MS;
  const f = host.facts.host;
  return (
    <p className="muted small">
      {f.os.prettyName} · {f.arch} · up {Math.round(f.uptimeSeconds / 86400)} d · reported {ago(host.lastReportAt)} by spar-agent {host.agentVersion}
      {stale && (
        <>
          {' · '}
          <span className="warn-text">no report for days: is the agent still running? (journalctl -u spar-agent)</span>
        </>
      )}
    </p>
  );
}

const isLocal = (a: string) => a.startsWith('127.') || a === '::1';

/** What the agent saw: exposure, runtimes, containers, sites, and what it could not see. */
export function HostFactsPanel({ facts }: { facts: HostFacts }) {
  const ports = new Map<string, HostFacts['listeners'][number] & { local: boolean }>();
  for (const l of facts.listeners) {
    if (!l.proto.startsWith('tcp')) continue;
    const k = `${l.port}:${l.process ?? ''}`;
    const local = isLocal(l.address);
    if (!ports.has(k) || (ports.get(k)!.local && !local)) ports.set(k, { ...l, local });
  }
  const errors = Object.entries(facts.errors);
  return (
    <section className="host-facts rise">
      <div className="fact-card">
        <p className="eyebrow">Listening</p>
        <ul className="ports">
          {[...ports.values()].map((l) => (
            <li key={`${l.port}${l.process}`} className={l.local ? 'local' : 'open'}>
              <code>{l.port}</code> <span>{l.process ?? 'unknown'}</span>
              <span className="muted small">{l.local ? 'this server only' : 'network'}{l.user ? ` · ${l.user}` : ''}</span>
            </li>
          ))}
        </ul>
        <p className="muted small">
          Firewall: {facts.firewall?.active ? `${facts.firewall.tool}${facts.firewall.defaultDeny ? ', denies by default' : ''}` : 'none active on the server'}
        </p>
      </div>
      <div className="fact-card">
        <p className="eyebrow">Runtimes</p>
        <ul className="plain">
          {facts.runtimes.map((r) => (
            <li key={r.path}>
              <strong>{r.name}</strong> {r.version} <span className="muted small">{r.path}</span>
            </li>
          ))}
          {facts.runtimes.length === 0 && <li className="muted small">None found</li>}
        </ul>
        {facts.docker && (
          <>
            <p className="eyebrow">Containers · Docker {facts.docker.version}</p>
            <ul className="plain">
              {facts.docker.containers.map((c) => (
                <li key={c.name}>
                  <strong>{c.name}</strong> <span className="muted small">{c.image}</span>
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
      <div className="fact-card">
        <p className="eyebrow">Serves</p>
        <ul className="plain">
          {facts.sites.flatMap((s) => s.names.map((n) => <li key={`${s.server}${n}`}>{n} <span className="muted small">{s.server}</span></li>))}
          {facts.sites.length === 0 && <li className="muted small">No nginx or Apache sites</li>}
        </ul>
        <p className="eyebrow">Patching</p>
        <p className="small">
          {facts.updates ? `${facts.updates.pending} updates pending, ${facts.updates.security} for security` : 'Pending updates unknown'}
          {facts.host.rebootRequired ? ' · reboot pending' : ''}
          <br />
          {facts.packages ? `${facts.packages.vulnerable} known vulnerabilities in OS packages (trivy ${facts.packages.version})` : 'OS packages not checked: trivy is not installed'}
        </p>
      </div>
      {errors.length > 0 && (
        <div className="fact-card wide">
          <p className="eyebrow">Could not check</p>
          <ul className="plain small">
            {errors.map(([k, v]) => (
              <li key={k}>
                <strong>{k}</strong>: <span className="muted">{v}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const describeWindow = (w: MaintenanceWindow, tz: string) =>
  `${[1, 2, 3, 4, 5, 6, 0].filter((d) => w.days.includes(d)).map((d) => DAYS[d]).join(', ')} from ${w.start} for ${w.durationMinutes / 60} h (${tz})`;

/**
 * When spar-agent may reboot the server for a pending kernel update. Both sides must agree: this window, and
 * the server's own config (installed with SPAR_ALLOW_REBOOT=1), so spar alone can never reboot a server.
 */
export function RebootWindow({ assetId, host }: { assetId: number; host: NonNullable<AssetPage['host']> }) {
  const current = host.maintenance;
  const [editing, setEditing] = useState(false);
  const [days, setDays] = useState<number[]>(current?.days ?? [2]);
  const [start, setStart] = useState(current?.start ?? '03:00');
  const [hours, setHours] = useState(current ? current.durationMinutes / 60 : 2);
  const save = useAction(() => api.setMaintenance(assetId, { days, start, durationMinutes: Math.round(hours * 60) }));
  const clear = useAction(() => api.clearMaintenance(assetId));
  const m = host.facts?.maintenance;
  const last = m?.lastReboot;
  const agentState = !host.facts
    ? null
    : m === undefined || m === null
      ? 'This server’s agent is older than v0.2.0 and cannot reboot: reinstall it to update.'
      : !m.allowed
        ? 'The server does not allow reboots yet. Reinstall the agent with SPAR_ALLOW_REBOOT=1 to let it: both this window and the server have to agree.'
        : m.held
          ? 'Reboots are held on the server (/etc/spar-agent/no-reboot exists).'
          : current && !m.windowInstalled
            ? 'The server picks up this window with its next report (within a day).'
            : null;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(undefined, { onSuccess: () => setEditing(false) });
  };
  return (
    <section className="panel reboot-window rise">
      <div className="section-head">
        <div>
          <p className="eyebrow">Reboot window</p>
          <h3 className="card-title">{current ? describeWindow(current, host.timeZone) : 'Off'}</h3>
        </div>
        {!editing && (
          <span className="title-actions">
            <button className="ghost small" onClick={() => setEditing(true)}>
              {current ? 'Change' : 'Set a window'}
            </button>
            {current && (
              <button className="ghost small" disabled={clear.isPending} onClick={() => clear.mutate()}>
                Turn off
              </button>
            )}
          </span>
        )}
      </div>
      <p className="muted small">
        Security updates install kernel fixes that only apply after a reboot. In this window spar-agent reboots the server, only if a reboot
        is pending, at most once per window, never within an hour of the last boot. Servers sharing a window take turns over its first half.
      </p>
      {editing && (
        <form className="window-form" onSubmit={submit}>
          <div className="day-picks">
            {[1, 2, 3, 4, 5, 6, 0].map((d) => (
              <label key={d} className={`day ${days.includes(d) ? 'on' : ''}`}>
                <input type="checkbox" checked={days.includes(d)} onChange={() => setDays(days.includes(d) ? days.filter((x) => x !== d) : [...days, d])} />
                {DAYS[d]}
              </label>
            ))}
          </div>
          <label>
            From <input type="time" value={start} onChange={(e) => setStart(e.target.value)} required />
          </label>
          <label>
            for
            <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
              {[0.5, 1, 2, 3, 4, 6].map((h) => (
                <option key={h} value={h}>
                  {h < 1 ? '30 min' : `${h} h`}
                </option>
              ))}
            </select>
          </label>
          <span className="muted small">{host.timeZone}</span>
          <button className="primary" disabled={save.isPending || days.length === 0}>
            Save
          </button>
          <button type="button" className="ghost" onClick={() => setEditing(false)}>
            Cancel
          </button>
        </form>
      )}
      {agentState && <p className={`notice ${m && !m.allowed ? '' : 'warn'} small`}>{agentState}</p>}
      {last && (
        <p className={`small ${last.problem ? 'warn-text' : 'muted'}`}>
          Last reboot by spar-agent {ago(last.at)}
          {last.problem ? `: ${last.problem}` : last.kernelBefore !== last.kernelAfter ? `: kernel ${last.kernelBefore} → ${last.kernelAfter}` : ''}
        </p>
      )}
      {(save.error ?? clear.error) && <p className="notice bad small">{(save.error ?? clear.error)!.message}</p>}
    </section>
  );
}
