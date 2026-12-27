import { useQueryClient } from '@tanstack/react-query';
import { type FormEvent, type ReactNode, useEffect, useRef, useState } from 'react';
import { api, type AssetPage as Page, type HostFacts, type MaintenanceWindow } from './api';
import { ago, healthOfSummary } from './health';
import { AssetIssues, date } from './issues';
import { PackagesTab } from './packages';
import { PageHeader } from './pages';
import { AssetIcon, ASSET_LABEL, Copy, Fact, Menu, Section, Status, Tabs } from './primitives';
import { distinctAssets, keys, useAction, useAsset, useProjects } from './queries';
import { freshKeys } from './shown-keys';

type Tab = 'issues' | 'packages' | 'details' | 'setup';

/**
 * Every asset, whatever its type, on the same page: who it is and whether spar is watching it, then Issues,
 * Packages (repositories only), Details (what spar knows about it) and Setup (what connects it to spar). Types differ only inside tabs.
 */
export function AssetPage({ assetId, tab }: { assetId: number; tab: Tab | null }) {
  const query = useAsset(assetId, 'open');
  const projects = useProjects();
  const scan = useScanNow(assetId, query.data);
  const removeDomain = useAction(() => api.removeDomain(assetId));
  const removeHost = useAction(() => api.removeHost(assetId));
  if (query.error) return <p className="notice bad">{query.error.message}</p>;
  const page = query.data;
  const summary = projects.data && distinctAssets(projects.data).find((a) => a.id === assetId);
  if (!page || !summary) return <div className="page loading" />;
  const { asset } = page;
  const health = healthOfSummary(summary);
  const needsSetup = health.state === 'setup' || health.state === 'problem';
  const current: Tab = tab ?? (needsSetup ? 'setup' : 'issues');
  const go = (t: Tab) => (location.hash = `#/assets/${assetId}/${t}`);
  const remove = asset.type === 'domain' ? removeDomain : asset.type === 'host' ? removeHost : null;

  return (
    <div className="page">
      <PageHeader
        crumb={
          <>
            <AssetIcon type={asset.type} id={asset.id} size={13} /> {ASSET_LABEL[asset.type]}
          </>
        }
        title={asset.name}
        sub={
          <>
            <Status health={health} />
            <Memberships page={page} />
          </>
        }
        actions={
          <>
            {scan.available && (
              <button className="primary" disabled={scan.busy} onClick={scan.start}>
                {scan.busy ? (
                  <>
                    <span className="spinner" /> {asset.type === 'domain' ? 'Checking' : 'Scanning'}
                  </>
                ) : asset.type === 'domain' ? (
                  'Check now'
                ) : (
                  'Scan now'
                )}
              </button>
            )}
            {remove && (
              <Menu
                items={[
                  {
                    label: `Remove ${ASSET_LABEL[asset.type].toLowerCase()}`,
                    danger: true,
                    onSelect: () =>
                      confirm(`Remove ${asset.name} and everything found on it?`) && remove.mutate(undefined, { onSuccess: () => (location.hash = '#/assets') }),
                  },
                ]}
              />
            )}
          </>
        }
      />
      {scan.error && <p className="notice bad">{scan.error.message}</p>}
      {page.historyMissed && (
        <p className="notice">
          spar could not search the git history here for secrets since {date(page.historyMissed.since)}.{' '}
          {page.historyMissed.reason === 'shallow'
            ? 'The workflow does not check it out in full. Merge spar’s update PR to change that.'
            : 'The search failed or took too long. It tries again every week, and the runs on GitHub say more.'}
        </p>
      )}
      <Tabs<Tab>
        value={current}
        onChange={go}
        tabs={[
          { id: 'issues', label: `Issues${page.issues.length ? ` ${page.issues.length}` : ''}` },
          ...(asset.type === 'repository' ? [{ id: 'packages' as const, label: 'Packages' }] : []),
          { id: 'details', label: 'Details' },
          { id: 'setup', label: 'Setup', attention: needsSetup },
        ]}
      />
      {current === 'issues' &&
        (needsSetup && page.issues.length === 0 ? (
          <div className="empty">
            spar is not watching this {ASSET_LABEL[asset.type].toLowerCase()} yet. <a href={`#/assets/${assetId}/setup`}>Finish setting it up</a>.
          </div>
        ) : !summary.lastScanAt && page.issues.length === 0 ? (
          <div className="empty">{health.state === 'off' ? `This repository is left out: ${health.detail}.` : 'spar hasn’t looked at this yet. Issues show up here after the first results.'}</div>
        ) : (
          <AssetIssues assetId={assetId} empty="Nothing open." />
        ))}
      {current === 'packages' && <PackagesTab assetId={assetId} />}
      {current === 'details' && <Details page={page} />}
      {current === 'setup' && <Setup page={page} />}
    </div>
  );
}

/** Scan now / Check now. The server knows whether one is running, so leaving the page and coming back changes nothing. */
function useScanNow(assetId: number, page: Page | undefined) {
  const client = useQueryClient();
  const scan = useAction(() => api.scanAsset(assetId));
  const scanning = page?.scanning ?? false;
  const wasScanning = useRef(false);
  useEffect(() => {
    // Just finished: its results change the counts everywhere.
    if (wasScanning.current && !scanning) for (const queryKey of [keys.projects, ['assets', assetId]]) void client.invalidateQueries({ queryKey });
    wasScanning.current = scanning;
  }, [scanning, assetId, client]);
  return {
    available: !!page && (!!page.repository?.active || !!page.domain?.verified),
    busy: scan.isPending || scanning,
    error: scan.error,
    start: () => scan.mutate(),
  };
}

/** The projects this asset is in. A server can be in several; anything else moves from one to the next. */
function Memberships({ page }: { page: Page }) {
  const projects = useProjects();
  const add = useAction((projectId: number) => api.addAssetsToProject(projectId, [page.asset.id]));
  const remove = useAction((projectId: number) => api.removeFromProject(projectId, page.asset.id));
  const memberOf = new Set(page.asset.projects.map((p) => p.id));
  const action = page.asset.projects.length === 0 ? 'Add to a project' : page.host ? 'Add to another project' : 'Move to another project';
  const others = (projects.data?.projects ?? []).filter((p) => !memberOf.has(p.id));
  return (
    <span className="memberships">
      {page.asset.projects.map((p) => (
        <span key={p.id} className="chip">
          <a href={`#/projects/${p.id}`}>{p.name}</a>
          <button aria-label={`Remove from ${p.name}`} disabled={remove.isPending} onClick={() => remove.mutate(p.id)}>
            ×
          </button>
        </span>
      ))}
      {others.length > 0 && (
        <select className="chip-select" value="" disabled={add.isPending} onChange={(e) => add.mutate(Number(e.target.value))} aria-label={action}>
          <option value="" disabled>
            {action}
          </option>
          {others.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      )}
    </span>
  );
}

// ---------- Details: what spar knows about the asset ----------

function Details({ page }: { page: Page }) {
  if (page.host) return page.host.facts ? <ServerDetails facts={page.host.facts} host={page.host} /> : <div className="empty">The Server Agent has not reported yet.</div>;
  if (page.domain) return <DomainDetails domain={page.domain} />;
  return <RepositoryDetails page={page} />;
}

function RepositoryDetails({ page }: { page: Page }) {
  const { repository: repo, lastRun } = page;
  return (
    <>
      <Section title="Latest scan" hint="On every push to the default branch, and on Scan now. Dependencies are matched against new advisories daily.">
        <dl className="facts">
          <Fact label="Branch">{repo ? <code>{repo.defaultBranch}</code> : '—'}</Fact>
          <Fact label="Scanned">
            {lastRun ? (
              <>
                {ago(lastRun.completedAt)} · <a href={lastRun.htmlUrl}>run on GitHub ↗</a>
              </>
            ) : (
              'Not yet'
            )}
          </Fact>
          {lastRun?.note && <Fact label="Note">{lastRun.note}</Fact>}
        </dl>
      </Section>
      <Section title="Pull request reviews" hint="spar comments on PRs with what they add and fix.">
        {page.pullRequests.length === 0 ? (
          <p className="hint">None yet.</p>
        ) : (
          <ul className="rows compact">
            {page.pullRequests.map((pr) => (
              <li key={pr.number} className="kv-row">
                <a href={pr.url}>#{pr.number} ↗</a>
                <span>{pr.newCount ? `${pr.newCount} new` : 'nothing new'}</span>
                <span>{pr.fixedCount ? `fixes ${pr.fixedCount}` : ''}</span>
                <span className="hint">{ago(pr.updatedAt)}</span>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </>
  );
}

function DomainDetails({ domain }: { domain: NonNullable<Page['domain']> }) {
  return (
    <Section title="Checks from outside" hint="Headers, TLS and certificates, DNS (SPF, DMARC, takeover), exposed files, leaked keys in scripts. Daily, and on Check now.">
      <dl className="facts">
        <Fact label="Domain">
          <code>{domain.hostname}</code>
        </Fact>
        <Fact label="Last check">{domain.lastCheckedAt ? ago(domain.lastCheckedAt) : 'Not yet'}</Fact>
        {domain.lastError && <Fact label="Problem">{domain.lastError}</Fact>}
      </dl>
    </Section>
  );
}

const isLocal = (a: string) => a.startsWith('127.') || a === '::1';
const uptime = (s: number) => (s < 86400 ? `${Math.max(1, Math.round(s / 3600))} h` : `${Math.round(s / 86400)} ${Math.round(s / 86400) === 1 ? 'day' : 'days'}`);

function ServerDetails({ facts, host }: { facts: HostFacts; host: NonNullable<Page['host']> }) {
  const ports = new Map<string, HostFacts['listeners'][number] & { local: boolean }>();
  for (const l of facts.listeners) {
    if (!l.proto.startsWith('tcp')) continue;
    const k = `${l.port}:${l.process ?? ''}`;
    const local = isLocal(l.address);
    if (!ports.has(k) || (ports.get(k)!.local && !local)) ports.set(k, { ...l, local });
  }
  const errors = Object.entries(facts.errors);
  return (
    <>
      <Section title="System">
        <dl className="facts">
          <Fact label="OS">{facts.host.os.prettyName}</Fact>
          <Fact label="Kernel">
            <code>{facts.host.kernelRunning}</code>
            {facts.host.rebootRequired && <span className="hint"> · reboot pending</span>}
          </Fact>
          <Fact label="Up">{uptime(facts.host.uptimeSeconds)}</Fact>
          <Fact label="Updates">{facts.updates ? `${facts.updates.pending} pending, ${facts.updates.security} for security` : 'unknown'}</Fact>
          <Fact label="OS packages">{facts.packages ? `${facts.packages.vulnerable} known vulnerabilities (trivy ${facts.packages.version})` : 'not checked: trivy is missing'}</Fact>
          <Fact label="Firewall">{facts.firewall?.active ? `${facts.firewall.tool}${facts.firewall.defaultDeny ? ', denies by default' : ''}` : 'none active'}</Fact>
          <Fact label="Reported">{host.lastReportAt ? `${ago(host.lastReportAt)} by Server Agent ${host.agentVersion}` : '—'}</Fact>
        </dl>
      </Section>
      <Section title="Listening" hint="Read from the server itself; spar scans no ports.">
        <table className="table">
          <thead>
            <tr>
              <th>Port</th>
              <th>Process</th>
              <th>User</th>
              <th>Reachable from</th>
            </tr>
          </thead>
          <tbody>
            {[...ports.values()].map((l) => (
              <tr key={`${l.port}${l.process}`} className={l.local ? 'quiet' : undefined}>
                <td className="mono">{l.port}</td>
                <td>{l.process ?? 'unknown'}</td>
                <td>{l.user ?? ''}</td>
                <td>{l.local ? 'this server only' : 'the network'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
      {(facts.runtimes.length > 0 || facts.docker) && (
        <Section title="Software">
          <table className="table">
            <tbody>
              {facts.runtimes.map((r) => (
                <tr key={r.path}>
                  <td>{r.name}</td>
                  <td className="mono">{r.version || '—'}</td>
                  <td className="hint">{r.path}</td>
                </tr>
              ))}
              {facts.docker?.containers.map((c) => (
                <tr key={c.name}>
                  <td>container {c.name}</td>
                  <td className="mono">{c.image}</td>
                  <td className="hint">Docker {facts.docker!.version}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}
      {facts.sites.length > 0 && (
        <Section title="Serves" hint="Sites nginx and Apache are configured for.">
          <p>{facts.sites.flatMap((s) => s.names).join(', ')}</p>
        </Section>
      )}
      {errors.length > 0 && (
        <Section title="Could not check">
          <dl className="facts">
            {errors.map(([k, v]) => (
              <Fact key={k} label={k}>
                {v}
              </Fact>
            ))}
          </dl>
        </Section>
      )}
    </>
  );
}

// ---------- Setup: what connects the asset to spar ----------

function Setup({ page }: { page: Page }) {
  if (page.host) return <ServerSetup assetId={page.asset.id} host={page.host} />;
  if (page.domain) return <DomainSetup assetId={page.asset.id} domain={page.domain} />;
  return <RepositorySetup page={page} />;
}

function RepositorySetup({ page }: { page: Page }) {
  const repo = page.repository;
  const retry = useAction(() => api.retrySetup(repo!.id), 'github');
  if (!repo) return null;
  const step = repo.active
    ? 'spar’s workflow is on the default branch: it scans on every push.'
    : repo.setupError
      ? repo.setupError
      : repo.setupPrUrl
        ? 'spar opened a pull request with its workflow. Merge it to start scanning.'
        : 'spar is opening a pull request with its workflow.';
  return (
    <Section title="GitHub" hint="Scans run in your GitHub Actions; spar collects the results. spar never clones your code; it keeps only the lines a finding points at.">
      <dl className="facts">
        <Fact label="Repository">{repo.fullName}</Fact>
        <Fact label="Workflow">{step}</Fact>
        {repo.setupPrUrl && repo.setupStatus === 'pr_open' && (
          <Fact label="Pull request">
            <a href={repo.setupPrUrl}>{repo.active ? 'An updated workflow is waiting for review' : 'Review and merge'} ↗</a>
          </Fact>
        )}
      </dl>
      {(repo.setupError || repo.setupStatus === 'pr_closed') && (
        <button className="secondary" disabled={retry.isPending} onClick={() => retry.mutate()}>
          {repo.setupStatus === 'pr_closed' ? 'Open the PR again' : 'Try again'}
        </button>
      )}
      {retry.error && <p className="notice bad">{retry.error.message}</p>}
    </Section>
  );
}

function DomainSetup({ assetId, domain }: { assetId: number; domain: NonNullable<Page['domain']> }) {
  const verify = useAction(() => api.verifyDomain(assetId));
  const result = verify.data;
  if (!domain.record) {
    return (
      <Section title="Verification" hint="spar checks a domain only while this record is in place, so it never probes a site that is not yours.">
        <p>
          <code>{domain.hostname}</code> is verified.
        </p>
      </Section>
    );
  }
  return (
    <Section title="Verify the domain" hint="Add this TXT record at your DNS provider and keep it: spar looks for it before every check.">
      <dl className="facts">
        <Fact label="Type">
          <code>TXT</code>
        </Fact>
        <Fact label="Name">
          <Copy value={domain.record.name} />
        </Fact>
        <Fact label="Value">
          <Copy value={domain.record.value} />
        </Fact>
      </dl>
      <button className="primary" disabled={verify.isPending} onClick={() => verify.mutate()}>
        {verify.isPending ? 'Looking…' : 'Verify'}
      </button>
      {result && !result.verified && (
        <p className="notice warn">
          {result.found.length ? `Found ${result.found.map((v) => `"${v}"`).join(', ')}, but not spar’s value.` : 'No TXT record there yet. Check that it is saved at your DNS provider; some take a few minutes to publish a change.'}
        </p>
      )}
      {verify.error && <p className="notice bad">{verify.error.message}</p>}
    </Section>
  );
}

const installCommand = ({ key, server }: { key: string; server: string }) =>
  `curl -fsSL https://raw.githubusercontent.com/swiftmade/spar-agent/main/install.sh | sudo SPAR_SERVER=${server} SPAR_AGENT_KEY=${key} sh`;

function ServerSetup({ assetId, host }: { assetId: number; host: NonNullable<Page['host']> }) {
  const [fresh, setFresh] = useState(() => freshKeys.get(assetId) ?? null);
  const rotate = useAction(() => api.rotateHostKey(assetId));
  const reporting = !!host.lastReportAt;
  return (
    <>
      <Section
        title="Server Agent"
        hint="A small program on the server (spar-agent). It reports what listens, which software runs, how SSH, the firewall and Docker are set up, and pending updates, once a day. It only connects out to spar."
      >
        {reporting && (
          <dl className="facts">
            <Fact label="Version">{host.agentVersion}</Fact>
            <Fact label="Last report">{ago(host.lastReportAt!)}</Fact>
          </dl>
        )}
        {fresh ? (
          <>
            <p>{reporting ? 'To reinstall, run this on the server as root:' : 'Run this on the server as root:'}</p>
            <Copy value={installCommand(fresh)} />
            <p className="hint warn-text">It contains the server’s key, shown only now. Add SPAR_ALLOW_REBOOT=1 to allow reboots in a window (below).</p>
          </>
        ) : (
          <p className="hint">
            {reporting ? 'To reinstall, or if the key leaked:' : 'The install command was shown when the server was added.'}{' '}
            <button
              className="secondary small"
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
            </button>{' '}
            (the old one stops working)
          </p>
        )}
        {rotate.error && <p className="notice bad">{rotate.error.message}</p>}
      </Section>
      {reporting && <RebootWindow assetId={assetId} host={host} />}
    </>
  );
}

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const WEEK = [1, 2, 3, 4, 5, 6, 0];
const describe = (w: MaintenanceWindow) => `${WEEK.filter((d) => w.days.includes(d)).map((d) => DAYS[d]).join(', ')}, ${w.start} for ${w.durationMinutes / 60} h`;

/** When the agent may reboot for a pending kernel update. Both this and the server's own config must agree. */
function RebootWindow({ assetId, host }: { assetId: number; host: NonNullable<Page['host']> }) {
  const current = host.maintenance;
  const [editing, setEditing] = useState(false);
  const [days, setDays] = useState<number[]>(current?.days ?? [2]);
  const [start, setStart] = useState(current?.start ?? '03:00');
  const [hours, setHours] = useState(current ? current.durationMinutes / 60 : 2);
  const save = useAction(() => api.setMaintenance(assetId, { days, start, durationMinutes: Math.round(hours * 60) }));
  const clear = useAction(() => api.clearMaintenance(assetId));
  const m = host.facts?.maintenance;
  const last = m?.lastReboot;
  const serverSays: ReactNode =
    m === undefined || m === null
      ? 'This server’s Server Agent is older than v0.2.0: reinstall it to use reboot windows.'
      : !m.allowed
        ? 'The server does not allow reboots: reinstall the Server Agent with SPAR_ALLOW_REBOOT=1.'
        : m.held
          ? 'Held on the server: /etc/spar-agent/no-reboot exists.'
          : current && !m.windowInstalled
            ? 'The server picks this up with its next report.'
            : 'The server allows reboots.';
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(undefined, { onSuccess: () => setEditing(false) });
  };
  return (
    <Section
      title="Reboot window"
      hint="Kernel fixes apply only after a reboot. In this window the Server Agent reboots the server if one is pending, at most once."
      action={
        !editing && (
          <span className="row-actions">
            <button className="secondary small" onClick={() => setEditing(true)}>
              {current ? 'Change' : 'Set a window'}
            </button>
            {current && (
              <button className="ghost small" disabled={clear.isPending} onClick={() => clear.mutate()}>
                Turn off
              </button>
            )}
          </span>
        )
      }
    >
      {editing ? (
        <form className="window-form" onSubmit={submit}>
          <span className="day-picks">
            {WEEK.map((d) => (
              <label key={d} className={days.includes(d) ? 'day on' : 'day'}>
                <input type="checkbox" checked={days.includes(d)} onChange={() => setDays(days.includes(d) ? days.filter((x) => x !== d) : [...days, d])} />
                {DAYS[d]}
              </label>
            ))}
          </span>
          <input type="time" value={start} onChange={(e) => setStart(e.target.value)} required aria-label="Start" />
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Length">
            {[0.5, 1, 2, 3, 4, 6].map((h) => (
              <option key={h} value={h}>
                {h < 1 ? '30 min' : `${h} h`}
              </option>
            ))}
          </select>
          <span className="hint">{host.timeZone}</span>
          <button className="primary small" disabled={save.isPending || days.length === 0}>
            Save
          </button>
          <button type="button" className="ghost small" onClick={() => setEditing(false)}>
            Cancel
          </button>
        </form>
      ) : (
        <dl className="facts">
          <Fact label="Window">{current ? `${describe(current)} (${host.timeZone})` : 'Off'}</Fact>
          <Fact label="Server">{serverSays}</Fact>
          {last && <Fact label="Last reboot">{last.problem ? <span className="warn-text">{last.problem}</span> : `${ago(last.at)}, kernel ${last.kernelBefore} → ${last.kernelAfter}`}</Fact>}
        </dl>
      )}
      {(save.error ?? clear.error) && <p className="notice bad">{(save.error ?? clear.error)!.message}</p>}
    </Section>
  );
}
