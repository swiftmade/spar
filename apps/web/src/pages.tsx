import { type ReactNode, useState } from 'react';
import { LicenseRulesDialog } from './licenses';
import { AddDialog, AddRepositories, GitHubConnect } from './add';
import { api, type AssetSummary, type AssetType, type AutoReason, type IssueView, type Overview, type ProjectRef, type ProjectsPage, type SeverityCounts } from './api';
import { healthOfSummary, type HealthState } from './health';
import { FixScope, type Focus, PLURAL, ScopeIssues } from './issues';
import { ASSET_LABEL, AssetIcon, Counts, inline, Menu, SEVERITIES, Status } from './primitives';
import { AUTO_LABEL } from './panel';
import { AddAssetsDialog, RenameProjectDialog } from './projects';
import { distinctAssets, useAction, useGitHub, useOverview, useProjects, useSetupSync } from './queries';
import { useUrlState } from './url-state';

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
 * is where someone decides to act or close the tab. So: the week in four numbers, what is left to set up, a
 * verdict, the few fixes behind it, and what spar cannot see. Until spar has looked at something there are no numbers
 * to show and no "nothing needs you" to say: only the steps that get it looking.
 */
export function HomePage() {
  const projects = useProjects();
  const overview = useOverview();
  const github = useGitHub();
  const assets = projects.data ? distinctAssets(projects.data) : [];
  const health = new Map(assets.map((a) => [a.id, healthOfSummary(a)]));
  const inState = (...states: HealthState[]) => assets.filter((a) => states.includes(health.get(a.id)!.state));
  const todo = [...inState('problem'), ...inState('setup')];
  const waiting = inState('waiting');
  const looked = assets.some((a) => a.lastScanAt);
  useSetupSync(!!github.data?.app && [...todo, ...waiting].some((a) => a.repository) || (assets.length === 0 && !!github.data?.app), !looked);

  const error = projects.error ?? overview.error;
  if (!projects.data || !overview.data) return error ? <p className="notice bad">{error.message}</p> : <div className="page loading" />;
  if (assets.length === 0) return <Welcome githubConnected={!!github.data?.app} />;
  const { urgent, open, severities, autoIgnored, week, alerts } = overview.data;
  const aside = (Object.entries(autoIgnored) as Array<[AutoReason, number]>).sort((a, b) => b[1] - a[1]);
  const stale = inState('stale');
  const steps = [...todo, ...waiting];
  const more = urgent.count - urgent.fixes.length;

  return (
    <div className="page home">
      {looked && (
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
      )}
      {urgent.count > 0 && <NextSteps assets={steps} title="Not set up yet" />}
      <h1 className="verdict">
        {urgent.count > 0
          ? urgent.count === 1
            ? '1 fix needs you.'
            : `${urgent.count} fixes need you.`
          : todo.length > 0
            ? stepsTitle(todo)
            : !looked
              ? waiting.length > 0
                ? 'Waiting for the first results.'
                : 'spar isn’t watching anything yet.'
              : waiting.length + stale.length > 0
                ? 'Nothing needs you, as far as spar can see.'
                : 'Nothing needs you.'}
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
      ) : looked ? (
        <p className="verdict-sub">
          {open === 0 ? 'No open issues' : `${open} open ${open === 1 ? 'issue' : 'issues'}, none critical or exploited in the wild`}
          {todo.length + waiting.length > 0 ? ' in what spar has looked at so far.' : '.'}
          {todo.length + waiting.length + stale.length === 0 && ` spar is watching ${assets.length === 1 ? 'your asset' : `all ${assets.length} assets`}.`}
        </p>
      ) : todo.some(isPullRequest) ? (
        <p className="verdict-sub">Each pull request adds one file: the workflow that runs spar’s scans in your GitHub Actions. The first scan starts when you merge it.</p>
      ) : waiting.length > 0 && todo.length === 0 ? (
        <p className="verdict-sub">You don’t need to do anything. The results show up here when spar has them.</p>
      ) : todo.length === 0 ? (
        <p className="verdict-sub">
          Your repositories are left out, because they are archived or their setup pull request was closed. <a href="#/assets">See them →</a>
        </p>
      ) : null}
      {urgent.count === 0 && <NextSteps assets={steps} />}
      {looked && <BlindSpots blind={stale} total={assets.length} alerts={alerts} />}
    </div>
  );
}

const isPullRequest = (a: AssetSummary) => healthOfSummary(a).state === 'setup' && !!a.repository;

function stepsTitle(todo: AssetSummary[]): string {
  const n = todo.length;
  if (todo.every(isPullRequest)) return n === 1 ? 'Merge 1 pull request to start scanning.' : `Merge ${n} pull requests to start scanning.`;
  const what = todo.some((a) => healthOfSummary(a).state === 'problem') ? 'attention' : 'setting up';
  return n === 1 ? `1 asset needs ${what}.` : `${n} assets need ${what}.`;
}

/** What stands between an asset and its first result, each with the one thing to do about it. */
function NextSteps({ assets, title }: { assets: AssetSummary[]; title?: string }) {
  const SHOWN = 8;
  if (assets.length === 0) return null;
  return (
    <section className="next-steps">
      {title && <h2>{title}</h2>}
      <ul className="rows">
        {assets.slice(0, SHOWN).map((a) => (
          <li key={a.id} className="next-step">
            <div>
              <a className="next-step-name" href={`#/assets/${a.id}/setup`}>
                <AssetIcon type={a.type} id={a.id} />
                {a.name}
              </a>
              {/* A pull request to merge says it all with its button. */}
              {!isPullRequest(a) && <Status health={healthOfSummary(a)} />}
            </div>
            <NextStep asset={a} />
          </li>
        ))}
      </ul>
      {assets.length > SHOWN && (
        <p className="more">
          <a href="#/assets">{assets.length - SHOWN} more →</a>
        </p>
      )}
    </section>
  );
}

function NextStep({ asset: a }: { asset: AssetSummary }) {
  const { state } = healthOfSummary(a);
  const github = (href: string, label: string, primary = false) => (
    <a className={`button small ${primary ? 'primary' : 'secondary'}`} href={href} target="_blank" rel="noreferrer">
      {label} ↗
    </a>
  );
  if (a.failedRun && state === 'problem') return github(a.failedRun.url, 'See the run');
  if (isPullRequest(a)) return github(a.repository!.setupPrUrl!, 'Review and merge', true);
  if (state === 'waiting') return a.repository?.active ? github(`https://github.com/${a.name}/actions/workflows/spar.yml`, 'See it on GitHub') : null;
  return (
    <a className={`button small ${state === 'setup' ? 'primary' : 'secondary'}`} href={`#/assets/${a.id}/setup`}>
      {state === 'problem' ? 'See what’s wrong' : a.domain ? 'Show the DNS record' : 'Show the install command'}
    </a>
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

/** Why "nothing needs you" might be wrong: assets spar stopped hearing from, and alerts that do not arrive. */
function BlindSpots({ blind, total, alerts }: { blind: AssetSummary[]; total: number; alerts: Overview['alerts'] }) {
  const decline = useAction(api.declineAlerts);
  const lines: ReactNode[] = [];
  if (blind.length > 0) {
    lines.push(
      <span key="assets">
        spar can’t see {blind.length === total && total > 1 ? `any of the ${total} assets` : `${blind.length} of ${total} ${total === 1 ? 'asset' : 'assets'}`}:{' '}
        {blind.length <= 3
          ? blind.map((a, i) => (
              <span key={a.id}>
                {i > 0 && ', '}
                <a href={`#/assets/${a.id}/setup`}>{a.name}</a> ({healthOfSummary(a).detail})
              </span>
            ))
          : 'they have gone quiet.'}
        {blind.length > 3 && (
          <>
            {' '}
            <a href="#/assets">See them →</a>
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
  const [adding, setAdding] = useState<'domain' | 'host' | null>(null);
  if (githubConnected && FROM_GITHUB.installed) {
    return (
      <div className="page welcome">
        <h1 className="verdict">Getting your repositories from GitHub.</h1>
        <p className="verdict-sub">They show up here in a moment, and spar opens a pull request in each.</p>
        <p className="hint">
          Nothing after a minute? <a href="#/settings">Check which repositories you chose</a>.
        </p>
      </div>
    );
  }
  return (
    <div className="page welcome">
      <PageHeader title="Welcome to spar" sub="Add what you want watched. Most teams start with their repositories." />
      {FROM_GITHUB.error && <p className="notice bad">{FROM_GITHUB.error}</p>}
      <div className="welcome-grid">
        <div className="welcome-card">
          <h3>Repositories</h3>
          <p className="hint">Dependencies, code and leaked secrets, scanned in your GitHub Actions. spar never clones your code; it keeps only the lines a finding points at.</p>
          {githubConnected ? <AddRepositories /> : <GitHubConnect />}
        </div>
        <div className="welcome-card">
          <h3>Domains and servers</h3>
          <p className="hint">Headers, TLS and exposed files checked from outside; servers report from inside with spar’s Server Agent.</p>
          <div className="row-actions">
            <button className="secondary" onClick={() => setAdding('domain')}>
              Add a domain
            </button>
            <button className="secondary" onClick={() => setAdding('host')}>
              Add a server
            </button>
          </div>
        </div>
      </div>
      {adding && <AddDialog initial={adding} onClose={() => setAdding(null)} />}
    </div>
  );
}

/** What GitHub's redirect back to spar said, read once and taken out of the address. */
const FROM_GITHUB = (() => {
  const q = new URLSearchParams(location.search);
  const said = { error: q.get('github_error'), installed: q.has('github_installed') };
  if (said.error || said.installed) history.replaceState(null, '', location.pathname + location.hash);
  return said;
})();

const ORDER: Record<HealthState, number> = { problem: 0, setup: 1, stale: 2, waiting: 3, watching: 4, off: 5 };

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
  const [type, setType] = useUrlState('type');
  if (!projects.data) return <div className="page loading" />;
  const assets = distinctAssets(projects.data);
  const types = (Object.keys(PLURAL) as AssetType[]).filter((t) => assets.some((a) => a.type === t));
  const shown = types.find((t) => t === type) ?? null; // the last asset of a type can be removed while it is selected
  const names = new Map<number, string[]>();
  for (const p of projects.data.projects) for (const a of p.assets) names.set(a.id, [...(names.get(a.id) ?? []), p.name]);
  return (
    <div className="page">
      <PageHeader title="Assets" sub="Everything spar watches. Add more with + Add." />
      {types.length > 1 && (
        <div className="segmented asset-types" role="group" aria-label="Filter by type">
          {[null, ...types].map((t) => (
            <button key={t ?? 'all'} aria-pressed={t === shown} className={t === shown ? 'on' : ''} onClick={() => setType(t ?? '')}>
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
  const [adding, setAdding] = useState(false);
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
        title={current.name}
        actions={
          current.id !== null && (
            <>
              {others.length > 0 && (
                <button className="secondary" onClick={() => setAdding(true)}>
                  Add assets
                </button>
              )}
              <Menu
                items={[
                  ...(scanned.length > 0 ? [{ label: `Download SBOM${scanned.length < repos.length ? ` (${scanned.length} of ${repos.length} repositories scanned)` : ''}`, onSelect: () => (location.href = `/api/projects/${current.id}/sbom`) }] : []),
                  ...(scanned.some((a) => a.notAffected) ? [{ label: 'Download VEX', onSelect: () => (location.href = `/api/projects/${current.id}/vex`) }] : []),
                  { label: 'License rules…', onSelect: () => setLicensing(true) },
                  { label: 'Rename…', onSelect: () => setRenaming(true) },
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
        <div className="empty">No assets in this project yet. {others.length > 0 ? 'Use Add assets for ones spar already has, or + Add for new ones.' : 'Add one with + Add.'}</div>
      ) : (
        <AssetRows assets={current.assets} onRemove={current.id === null ? undefined : (a) => removeAsset.mutate(a.id)} />
      )}
      {licensing && 'licenses' in current && <LicenseRulesDialog project={current} onClose={() => setLicensing(false)} />}
      {renaming && current.id !== null && <RenameProjectDialog project={current} onClose={() => setRenaming(false)} />}
      {adding && current.id !== null && <AddAssetsDialog project={current} onClose={() => setAdding(false)} />}
      <h2 className="subhead">Issues</h2>
      <ScopeIssues scope={project} empty="Nothing open in this project." />
    </div>
  );
}
