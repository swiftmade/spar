import { type FormEvent, type ReactNode, useState } from 'react';
import { LicenseRulesDialog } from './licenses';
import { GitHubConnect } from './add';
import { api, type AssetSummary, type AssetType, type AutoReason, type IssueView, type Overview, type ProjectRef, type ProjectsPage, type SeverityCounts } from './api';
import { healthOfSummary, type HealthState } from './health';
import { FixScope, type Focus, PLURAL, ScopeIssues } from './issues';
import { ASSET_LABEL, AssetIcon, Counts, inline, Menu, SEVERITIES, Status } from './primitives';
import { AUTO_LABEL } from './panel';
import { distinctAssets, useAction, useGitHub, useOverview, useProjects } from './queries';

export function PageHeader({ title, sub, actions, crumb }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode; crumb?: ReactNode }) {
  return (
    <header className="page-head">
      <div>
        {crumb && <div className="crumb">{crumb}</div>}
        <h1>{title}</h1>
        {sub && <div className="page-sub">{sub}</div>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}


/**
 * Home answers one question: does anything need me, and can I trust that answer? Alerts carry the news; this
 * is where someone decides to act or close the tab. So: the week in four numbers, a verdict, the few fixes behind
 * it, and what spar cannot see (only if there is something). It is no longer with fifty assets than with four.
 */
export function HomePage() {
  const projects = useProjects();
  const overview = useOverview();
  const github = useGitHub();
  const error = projects.error ?? overview.error;
  if (!projects.data || !overview.data) return error ? <p className="notice bad">{error.message}</p> : <div className="page loading" />;
  const assets = distinctAssets(projects.data);
  if (assets.length === 0) return <Welcome githubConnected={!!github.data?.app} />;
  const { urgent, open, severities, autoIgnored, week, alerts } = overview.data;
  const aside = (Object.entries(autoIgnored) as Array<[AutoReason, number]>).sort((a, b) => b[1] - a[1]);
  const blind = assets.filter((a) => healthOfSummary(a).state !== 'watching');
  const more = urgent.count - urgent.fixes.length;

  return (
    <div className="page home">
      <ul className="stats">
        <Stat href="#/issues" label="Open" n={open}>
          <SeverityBar counts={severities} />
        </Stat>
        <Stat href="#/issues/new" label="New" n={week.new}>
          this week
        </Stat>
        <Stat href="#/issues/fixed" label="Fixed" n={week.fixed}>
          this week
        </Stat>
        <Stat href="#/issues/auto" label="Auto-ignored" n={aside.reduce((sum, [, n]) => sum + n, 0)}>
          {aside.length ? `mostly ${AUTO_LABEL[aside[0][0]]}` : 'nothing put aside'}
        </Stat>
      </ul>
      <h1 className="verdict">
        {urgent.count === 1 ? '1 fix needs you.' : urgent.count > 1 ? `${urgent.count} fixes need you.` : blind.length > 0 ? 'Nothing needs you, as far as spar can see.' : 'Nothing needs you.'}
      </h1>
      {urgent.count > 0 ? (
        <>
          <ul className="rows acts">
            {urgent.fixes.map((fix) => (
              <li key={fix.key}>
                <a className="act" href={`#/issues/urgent/${encodeURIComponent(fix.key)}`}>
                  <span className="act-title">{inline(fix.title)}</span>
                  <span className="issue-meta">
                    <FixScope fix={fix} />
                  </span>
                  <span className={`act-why ${fix.knownExploited ? 'kev-text' : ''}`}>{fix.knownExploited ? 'exploited in the wild' : 'critical'}</span>
                </a>
              </li>
            ))}
          </ul>
          {more > 0 && (
            <p className="more">
              <a href="#/issues/urgent">{more} more →</a>
            </p>
          )}
        </>
      ) : (
        <p className="verdict-sub">
          {open === 0 ? 'No open issues.' : `${open} open ${open === 1 ? 'issue' : 'issues'}, none critical or exploited in the wild.`}
          {blind.length === 0 && ` spar is watching ${assets.length === 1 ? 'your asset' : `all ${assets.length} assets`}.`}
        </p>
      )}
      <BlindSpots blind={blind} total={assets.length} alerts={alerts} />
    </div>
  );
}

function Stat({ href, label, n, children }: { href: string; label: string; n: number; children: ReactNode }) {
  return (
    <li>
      <a href={href}>
        <span className="stat-label">{label}</span>
        <span className="stat-n">{n}</span>
        <span className="hint">{children}</span>
      </a>
    </li>
  );
}

function SeverityBar({ counts }: { counts: SeverityCounts }) {
  const present = SEVERITIES.filter((s) => counts[s]);
  const text = present.map((s) => `${counts[s]} ${s}`).join(', ');
  return (
    <span className="stat-bar" role="img" aria-label={text || 'none'} title={text}>
      {present.map((s) => (
        <span key={s} className={`sev-fill-${s}`} style={{ flexGrow: counts[s] }} />
      ))}
    </span>
  );
}

/** Why "nothing needs you" might be wrong: assets spar is not watching, and alerts that do not arrive. */
function BlindSpots({ blind, total, alerts }: { blind: AssetSummary[]; total: number; alerts: Overview['alerts'] }) {
  const decline = useAction(api.declineAlerts);
  const states = blind.map((a) => healthOfSummary(a).state);
  const n = (s: HealthState) => states.filter((x) => x === s).length;
  const lines: ReactNode[] = [];
  if (blind.length > 0) {
    lines.push(
      <span key="assets">
        spar can’t see {blind.length === total && total > 1 ? `any of the ${total} assets` : `${blind.length} of ${total} ${total === 1 ? 'asset' : 'assets'}`}:{' '}
        {blind.length <= 3
          ? blind.map((a, i) => (
              <span key={a.id}>
                {i > 0 && ', '}
                <a href={`#/assets/${a.id}/setup`}>{a.name}</a> ({healthOfSummary(a).label.replace(/^\w(?!erver Agent)/, (c) => c.toLowerCase())})
              </span>
            ))
          : [n('setup') && `${n('setup')} waiting for setup`, n('stale') && `${n('stale')} gone quiet`, n('problem') && `${n('problem')} failing`].filter(Boolean).join(', ')}
        {blind.length > 3 && (
          <>
            {' '}
            <a href="#/assets">see them →</a>
          </>
        )}
      </span>,
    );
  }
  if (alerts.lastError) {
    lines.push(
      <span key="alerts">
        Alerts aren’t arriving: {alerts.lastError}. <a href="#/settings">Check the webhook →</a>
      </span>,
    );
  } else if (!alerts.configured && !alerts.declined) {
    lines.push(
      <span key="alerts">
        spar has nowhere to tell you about urgent issues. <a href="#/settings">Set up alerts →</a>{' '}
        <button className="link" disabled={decline.isPending} onClick={() => decline.mutate()}>
          No thanks
        </button>
      </span>,
    );
  }
  if (lines.length === 0) return null;
  return (
    <ul className="blind">
      {lines.map((l, i) => (
        <li key={i}>{l}</li>
      ))}
    </ul>
  );
}

/** Every open issue, by fix, worst first. The overview links here with a filter on, and one fix open. */
export function IssuesPage({ focus, view, openFix }: { focus: Focus; view: IssueView; openFix: string | null }) {
  const projects = useProjects();
  const assets = projects.data ? distinctAssets(projects.data) : [];
  return (
    <div className="page">
      <PageHeader title="Issues" sub={projects.data && `Across ${assets.length} ${assets.length === 1 ? 'asset' : 'assets'}`} />
      <ScopeIssues scope="all" focus={focus} initialView={view} openFix={openFix} empty="Nothing open. spar keeps watching." />
    </div>
  );
}

function Welcome({ githubConnected }: { githubConnected: boolean }) {
  return (
    <div className="page welcome">
      <PageHeader title="Welcome to spar" sub="Add what you want watched. Most teams start with their repositories." />
      <div className="welcome-grid">
        <div className="welcome-card">
          <h3>Repositories</h3>
          <p className="hint">Dependencies, code and leaked secrets, scanned in your GitHub Actions. spar never clones your code; it keeps only the lines a finding points at.</p>
          {githubConnected ? <p className="hint">Use + Add to choose repositories.</p> : <GitHubConnect />}
        </div>
        <div className="welcome-card">
          <h3>Domains and servers</h3>
          <p className="hint">Headers, TLS and exposed files checked from outside; servers report from inside with spar’s Server Agent.</p>
          <p className="hint">Use + Add in the sidebar.</p>
        </div>
      </div>
    </div>
  );
}

const ORDER: Record<HealthState, number> = { problem: 0, setup: 1, stale: 2, watching: 3 };

/** Assets as rows: what it is, whether spar is watching it, what is open. Needing attention first. */
export function AssetRows({ assets, projectNames, onRemove }: { assets: AssetSummary[]; projectNames?: Map<number, string[]>; onRemove?: (a: AssetSummary) => void }) {
  const sorted = [...assets].sort((a, b) => ORDER[healthOfSummary(a).state] - ORDER[healthOfSummary(b).state] || a.name.localeCompare(b.name));
  return (
    <ul className="rows assets">
      {sorted.map((a) => {
        const h = healthOfSummary(a);
        return (
          <li key={a.id} className="asset-row">
            <a className="asset-link" href={`#/assets/${a.id}${h.state === 'setup' || h.state === 'problem' ? '/setup' : ''}`}>
              <AssetIcon type={a.type} id={a.id} />
              <span className="asset-name">{a.name}</span>
              <span className="sr-only">{ASSET_LABEL[a.type]}</span>
            </a>
            {projectNames && <span className="asset-projects">{(projectNames.get(a.id) ?? []).join(', ')}</span>}
            <Status health={h} />
            <Counts counts={a.openIssues} empty="" />
            {onRemove && (
              <button className="ghost small" title="Remove from this project; the asset stays in spar" onClick={() => onRemove(a)}>
                Remove
              </button>
            )}
          </li>
        );
      })}
    </ul>
  );
}

export function AssetsPage() {
  const projects = useProjects();
  const [type, setType] = useState<AssetType | null>(null);
  if (!projects.data) return <div className="page loading" />;
  const assets = distinctAssets(projects.data);
  const types = (Object.keys(PLURAL) as AssetType[]).filter((t) => assets.some((a) => a.type === t));
  const shown = type && types.includes(type) ? type : null; // the last asset of a type can be removed while it is selected
  const names = new Map<number, string[]>();
  for (const p of projects.data.projects) for (const a of p.assets) names.set(a.id, [...(names.get(a.id) ?? []), p.name]);
  return (
    <div className="page">
      <PageHeader title="Assets" sub="Everything spar watches. Add more with + Add." />
      {types.length > 1 && (
        <div className="segmented asset-types" role="group" aria-label="Filter by type">
          {[null, ...types].map((t) => (
            <button key={t ?? 'all'} aria-pressed={t === shown} className={t === shown ? 'on' : ''} onClick={() => setType(t)}>
              {t ? PLURAL[t][1] : 'All'} <span className="hint">{t ? assets.filter((a) => a.type === t).length : assets.length}</span>
            </button>
          ))}
        </div>
      )}
      {assets.length === 0 ? <div className="empty">Nothing yet.</div> : <AssetRows assets={shown ? assets.filter((a) => a.type === shown) : assets} projectNames={names} />}
    </div>
  );
}

/** A project (or the assets in none): its assets, then their issues. */
export function ProjectPage({ project }: { project: Exclude<ProjectRef, 'all'> }) {
  const projects = useProjects();
  const [renaming, setRenaming] = useState(false);
  const [licensing, setLicensing] = useState(false);
  const remove = useAction(() => api.deleteProject(project as number));
  const removeAsset = useAction((assetId: number) => api.removeFromProject(project as number, assetId));
  if (!projects.data) return <div className="page loading" />;
  const page = projects.data;
  const current = project === 'unassigned' ? { id: null, name: 'Not in a project', assets: page.unassigned.assets } : page.projects.find((p) => p.id === project);
  if (!current) return <p className="notice bad">This project does not exist (any more).</p>;
  const repos = current.assets.filter((a) => a.type === 'repository');
  const scanned = repos.filter((a) => a.lastScanAt);
  const others = distinctAssets(page).filter((a) => !current.assets.some((c) => c.id === a.id));
  return (
    <div className="page">
      <PageHeader
        crumb="Project"
        title={renaming && current.id ? <RenameProject id={current.id} name={current.name} onDone={() => setRenaming(false)} /> : current.name}
        actions={
          current.id !== null && (
            <>
              {others.length > 0 && <AddExisting projectId={current.id} candidates={others} />}
              <Menu
                items={[
                  ...(scanned.length > 0 ? [{ label: `Download SBOM${scanned.length < repos.length ? ` (${scanned.length} of ${repos.length} repositories scanned)` : ''}`, onSelect: () => (location.href = `/api/projects/${current.id}/sbom`) }] : []),
                  ...(scanned.some((a) => a.notAffected) ? [{ label: 'Download VEX', onSelect: () => (location.href = `/api/projects/${current.id}/vex`) }] : []),
                  { label: 'License rules…', onSelect: () => setLicensing(true) },
                  { label: 'Rename', onSelect: () => setRenaming(true) },
                  {
                    label: 'Delete project',
                    danger: true,
                    onSelect: () =>
                      confirm(`Delete ${current.name}? Its assets stay in spar.`) && remove.mutate(undefined, { onSuccess: () => (location.hash = '#/') }),
                  },
                ]}
              />
            </>
          )
        }
      />
      {current.assets.length === 0 ? (
        <div className="empty">No assets in this project yet. Add new ones with + Add, or existing ones above.</div>
      ) : (
        <AssetRows assets={current.assets} onRemove={current.id === null ? undefined : (a) => removeAsset.mutate(a.id)} />
      )}
      {licensing && 'licenses' in current && <LicenseRulesDialog project={current} onClose={() => setLicensing(false)} />}
      <h2 className="subhead">Issues</h2>
      <ScopeIssues scope={project} empty="Nothing open in this project." />
    </div>
  );
}

function RenameProject({ id, name, onDone }: { id: number; name: string; onDone: () => void }) {
  const [value, setValue] = useState(name);
  const rename = useAction(() => api.renameProject(id, value));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    rename.mutate(undefined, { onSuccess: onDone });
  };
  return (
    <form className="inline rename" onSubmit={submit}>
      <input autoFocus value={value} onChange={(e) => setValue(e.target.value)} required maxLength={80} onKeyDown={(e) => e.key === 'Escape' && onDone()} />
      <button className="primary small" disabled={rename.isPending}>
        Save
      </button>
      {rename.error && <span className="notice bad">{rename.error.message}</span>}
    </form>
  );
}

function AddExisting({ projectId, candidates }: { projectId: number; candidates: AssetSummary[] }) {
  const add = useAction((assetId: number) => api.addToProject(projectId, assetId));
  return (
    <select className="secondary-select" value="" disabled={add.isPending} onChange={(e) => add.mutate(Number(e.target.value))} aria-label="Add an existing asset">
      <option value="" disabled>
        Add existing asset…
      </option>
      {candidates.map((a) => (
        <option key={a.id} value={a.id}>
          {a.name}
        </option>
      ))}
    </select>
  );
}
