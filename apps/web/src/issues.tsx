import { createContext, useCallback, type ReactNode, useContext, useEffect, useState } from 'react';
import { api, type AssetType, type Finding, type AutoIgnored, type AutoReason, type Fix, type IssueView, type Issue, type ProjectRef, type Severity, type Standing } from './api';
import { ref, targets, useDecisions, useLeaving } from './decisions';
import { ago } from './health';
import { IgnoreDialog, JUSTIFICATION_LABEL } from './ignore';
import { MarkFixedDialog, Note } from './mark-fixed';
import { AssetIcon, CopyButton, inline, Prose, SEVERITIES, Sev } from './primitives';
import { AUTO_LABEL, AUTO_WHY, SidePanel, VulnerabilityDetail } from './panel';
import { promptFor } from './prompt';
import { useAsset, useProjectIssues } from './queries';
import { useUrlSearch, useUrlState } from './url-state';

const KIND: Record<Finding['kind'], string> = {
  dependency: 'Dependency',
  license: 'License',
  code: 'Code',
  secret: 'Secret',
  iac: 'Infrastructure',
  web: 'Web',
  tls: 'TLS',
  dns: 'DNS',
  host: 'Server',
};

const firstSeen = (i: Issue) => i.findings.map((f) => f.firstSeenAt).sort()[0];

export const isUrgent = (i: { severity: Severity; knownExploited: boolean }) => i.knownExploited || i.severity === 'critical';

const PROMPT_LABEL = 'Copy prompt for AI agent';

/** Fixed because someone said so, which no scan has confirmed yet. For a secret none ever will. */
const isMarkedFixed = (i: Issue) => i.findings.some((f) => f.status === 'fixed' && f.markedFixedAt);
/** A secret spar never saw in the code itself, or had closed by itself before it looked through history. */
const onlyInHistory = (f: Finding) => f.tool === 'gitleaks-history';
/** What can be decided from a list: anything open or ignored; of the fixed, only what a person marked so. */
const selectable = (i: Issue) => i.findings[0].status !== 'fixed' || isMarkedFixed(i);

/** Which issues are ticked, by ref. Ticking a fix ticks its issues. */
const Selection = createContext<{ selected: ReadonlySet<string>; set: (issues: Issue[], on: boolean) => void }>({ selected: new Set(), set: () => undefined });

/** The issue shown at the side, by ref. */
const Opened = createContext<{ opened: string | null; open: (issue: Issue) => void }>({ opened: null, open: () => undefined });

/** What people look for: the kinds of finding, with everything about a domain as one. */
const TYPES = [
  ['dependency', 'Dependencies'],
  ['code', 'Code'],
  ['secret', 'Secrets'],
  ['iac', 'Infrastructure'],
  ['license', 'Licenses'],
  ['domain', 'Domains'],
  ['host', 'Servers'],
] as const;
const typeOf = (i: Issue): string => (i.kind === 'web' || i.kind === 'tls' || i.kind === 'dns' ? 'domain' : i.kind);
const matches = (i: Issue, words: string[]) => {
  const text = [i.title, i.file, i.asset.name, ...i.projects.map((p) => p.name), ...i.findings.flatMap((f) => [f.ruleId, f.title])].join(' ').toLowerCase();
  return words.every((w) => text.includes(w));
};

function Pick({ issues, label }: { issues: Issue[]; label: string }) {
  const { selected, set } = useContext(Selection);
  const some = issues.some((i) => selected.has(ref(i)));
  const all = issues.length > 0 && issues.every((i) => selected.has(ref(i)));
  if (issues.length === 0) return null;
  return (
    <label className="issue-pick">
      <input type="checkbox" aria-label={`Select ${label}`} checked={all} ref={(el) => void (el && (el.indeterminate = some && !all))} onChange={() => set(issues, !all)} />
    </label>
  );
}

/** What to do with the ticked issues. Stays in view at the bottom while scrolling. */
function BulkBar({ issues, total, status, onAll, onClear }: { issues: Issue[]; total: number; status: IssueView; onAll: () => void; onClear: () => void }) {
  const [ignoring, setIgnoring] = useState(false);
  const [fixing, setFixing] = useState(false);
  const { attempt, busy } = useDecisions();
  const waiting = issues.some((i) => busy.has(ref(i)));
  const act = async (decision: Parameters<typeof attempt>[0]) => (await attempt(decision)) && onClear();
  return (
    <div className="bulk" role="region" aria-label="Selected issues">
      <span className="bulk-count">
        {issues.length} {issues.length === 1 ? 'issue' : 'issues'} selected
        {issues.length < total && (
          <button className="link" onClick={onAll}>
            Select all {total}
          </button>
        )}
        <button className="link" onClick={onClear}>
          Clear
        </button>
      </span>
      <span className="actions">
        <CopyButton className="secondary small" text={() => promptFor(issues)} label={PROMPT_LABEL} />
        {status === 'open' || status === 'auto' ? (
          <>
            <button className="secondary small" onClick={() => setIgnoring(true)}>
              Ignore…
            </button>
            <button className="secondary small" disabled={waiting} onClick={() => setFixing(true)}>
              Mark fixed…
            </button>
          </>
        ) : (
          <button className="secondary small" disabled={waiting} onClick={() => act(reopening(issues))}>
            Reopen
          </button>
        )}
      </span>
      {fixing && <MarkFixedDialog issues={issues} onClose={() => setFixing(false)} onDone={onClear} />}
      {ignoring && <IgnoreDialog issues={issues} onClose={() => setIgnoring(false)} onDone={onClear} />}
    </div>
  );
}

const count = (n: number) => (n === 1 ? '1 issue' : `${n} issues`);
const reopening = (issues: Issue[]) => ({ issues, save: () => api.decide(targets(issues), { action: 'reopen' }), done: `Reopened ${count(issues.length)}.` });

/** Shows issues under Open whatever spar thinks of them, or lets it judge them again. */
const keeping = (issues: Issue[], keep: boolean) => ({
  issues,
  save: () => api.decide(targets(issues), { action: 'keep', keep }),
  done: keep ? `Moved ${count(issues.length)} to Open. spar won’t put ${issues.length === 1 ? 'it' : 'them'} aside again.` : `spar decides about ${count(issues.length)} again.`,
  undo: () => api.decide(targets(issues), { action: 'keep', keep: !keep }),
});

export const date = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

export type Focus = 'urgent' | 'new' | null;

const VIEWS = ['open', 'fixed', 'ignored', 'auto'] as const satisfies readonly IssueView[];

function useStatus(initial: IssueView): [IssueView, (s: IssueView) => void] {
  const [status, setStatus] = useUrlState('show', initial);
  return [VIEWS.find((v) => v === status) ?? initial, setStatus];
}

/** The issues of a project, the unassigned assets, or everything: grouped by fix, or one by one. */
export function ScopeIssues({ scope, empty, focus = null, initialView = 'open', openFix = null }: { scope: ProjectRef; empty: ReactNode; focus?: Focus; initialView?: IssueView; openFix?: string | null }) {
  const [status, setStatus] = useStatus(initialView);
  const query = useProjectIssues(scope, status);
  return (
    <IssueQueue
      issues={query.isPlaceholderData ? null : (query.data?.issues ?? null)}
      fixes={query.data?.fixes.map((f) => ({ ...f, projects: f.projects.filter((p) => p.id !== scope) })) ?? []} // on a project's page, name only the others it touches
      autoIgnored={query.data?.autoIgnored}
      standing={query.data?.standing}
      error={query.error}
      status={status}
      onStatus={setStatus}
      empty={empty}
      initialFocus={focus}
      openFix={openFix}
    />
  );
}

/** One asset's issues. */
export function AssetIssues({ assetId, empty }: { assetId: number; empty: ReactNode }) {
  const [status, setStatus] = useStatus('open');
  const query = useAsset(assetId, status);
  return <IssueQueue issues={query.isPlaceholderData ? null : (query.data?.issues ?? null)} autoIgnored={query.data?.autoIgnored} standing={query.data?.standing} error={query.error} status={status} onStatus={setStatus} empty={empty} />;
}

/**
 * Issues, worst first (exploited in the wild, then severity), under a bar of where everything in scope stands. The
 * bar and the filters stay the same, and in the same place, on every tab. Across
 * assets they come grouped by fix; within one asset, one by one. Rows open in place.
 */
function IssueQueue({
  issues,
  fixes,
  autoIgnored = {},
  standing,
  error,
  status,
  onStatus,
  empty,
  initialFocus = null,
  openFix = null,
}: {
  issues: Issue[] | null;
  /** Given across assets only: how the issues group by fix. */
  fixes?: Fix[];
  /** How many spar put aside, by reason. */
  autoIgnored?: AutoIgnored;
  /** Where everything in scope stands, whatever is filtered. */
  standing?: Standing;
  error: Error | null;
  status: IssueView;
  onStatus: (s: IssueView) => void;
  empty: ReactNode;
  initialFocus?: Focus;
  openFix?: string | null;
}) {
  const [chosenSeverity, setSeverity] = useUrlState('severity');
  // Chosen in the bar, which counts severities of open issues only.
  const severity = (status === 'open' && SEVERITIES.find((s) => s === chosenSeverity)) || null;
  const [chosenType, setType] = useUrlState('type');
  const [search, setSearch] = useUrlSearch();
  const [opened, setOpened] = useState<string | null>(null);
  const close = useCallback(() => setOpened(null), []);
  const [focus, setFocus] = useUrlState('only', initialFocus ?? 'all');
  const [list, setList] = useUrlState('list', 'fixes');
  const byFix = list !== 'issues';
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set());
  if (error) return <p className="notice bad">{error.message}</p>;
  const all = issues ?? [];
  // A chosen type stays chosen on a tab that has none of it, so what is filtered is always in sight.
  const type = TYPES.find(([id]) => id === chosenType)?.[0] ?? null;
  const types = TYPES.map(([id, label]) => [id, label, all.filter((i) => typeOf(i) === id).length] as const).filter(([id, , n]) => n > 0 || id === type);
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const aside = (Object.entries(autoIgnored) as Array<[AutoReason, number]>).sort((a, b) => b[1] - a[1]);
  const asideTotal = aside.reduce((sum, [, n]) => sum + n, 0);
  const active = status === 'open' ? focus : null;
  const shown = all.filter(
    (i) => (!severity || i.severity === severity) && (!type || typeOf(i) === type) && matches(i, words) && (active !== 'new' || i.isNew) && (active !== 'urgent' || isUrgent(i)),
  );
  // Only what is on screen: filtering something out must not leave it ticked out of sight.
  const choices = shown.filter(selectable);
  const picked = choices.filter((i) => ticked.has(ref(i)));
  const selection = {
    selected: new Set(picked.map(ref)),
    set: (issues: Issue[], on: boolean) => {
      const next = new Set(picked.map(ref));
      for (const i of issues) on ? next.add(ref(i)) : next.delete(ref(i));
      setTicked(next);
    },
  };
  const urgent = all.filter(isUrgent).length;
  const fresh = all.filter((i) => i.isNew).length;
  const show = (s: IssueView) => (setTicked(new Set()), setOpened(null), onStatus(s));
  const grouped = !!fixes && byFix && status === 'open';
  // In the order the rows are in, for stepping through them from the panel.
  const inOrder = grouped ? fixes.flatMap((f) => f.issues).flatMap((r) => shown.find((i) => ref(i) === r) ?? []) : shown;
  const at = inOrder.findIndex((i) => ref(i) === opened);
  const current = all.find((i) => ref(i) === opened);
  const step = (by: 1 | -1) => (at >= 0 && inOrder[at + by] ? () => setOpened(ref(inOrder[at + by])) : null);
  const focusButton = (f: Exclude<Focus, null>, label: string) => (
    <button className={active === f ? 'link on' : 'link'} aria-pressed={active === f} onClick={() => setFocus(active === f ? 'all' : f)}>
      {active === f ? `Only ${label} · show all` : label}
    </button>
  );

  return (
    <div className="queue">
      {standing && (
        <StandingBar
          standing={standing}
          severity={severity}
          onSeverity={(s) => (show('open'), setSeverity(s === severity ? '' : s))}
          onStatus={(s) => (show(s), setSeverity(''))}
        />
      )}
      <div className="queue-bar">
        <div className="queue-modes">
          <div className="segmented" role="tablist" aria-label="Status">
            {VIEWS.map((s) => (
              <button key={s} role="tab" aria-selected={s === status} className={s === status ? 'on' : ''} onClick={() => show(s)}>
                {s === 'auto' ? 'Auto-ignored' : s[0].toUpperCase() + s.slice(1)}
                {s === 'auto' && asideTotal > 0 && <span className="hint"> {asideTotal}</span>}
              </button>
            ))}
          </div>
          {fixes && status === 'open' && all.length > 0 && (
            <button className="ghost small" onClick={() => setList(byFix ? 'issues' : 'fixes')}>
              {byFix ? 'Show one by one' : 'Group by fix'}
            </button>
          )}
        </div>
        <div className="filters" aria-label="Filter">
          <select className="filter-select" value={type ?? ''} onChange={(e) => setType(e.target.value)} aria-label="Filter by type">
            <option value="">All types</option>
            {types.map(([id, label, n]) => (
              <option key={id} value={id}>
                {label} ({n})
              </option>
            ))}
          </select>
          <input className="issue-search" type="search" placeholder="Search" aria-label="Search issues" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
      </div>
      {/* Always there, so the list starts at the same height on every tab. */}
      <p className="queue-news">
        {status === 'open' && urgent > 0 && focusButton('urgent', `${urgent} critical or exploited`)}
        {status === 'open' && urgent > 0 && fresh > 0 && ' · '}
        {status === 'open' && fresh > 0 && focusButton('new', `${fresh} new this week`)}
        {status === 'auto' && aside.length > 0 && `${aside.map(([reason, n]) => `${n} ${AUTO_LABEL[reason]}`).join(', ')}. They come back if that changes, or if attackers start using them.`}
        {status === 'fixed' && all.length > 0 && 'Confirmed by a scan, or marked fixed by someone.'}
        {status === 'ignored' && all.length > 0 && 'Ignored by someone, with a reason.'}
      </p>
      <Opened.Provider value={{ opened, open: (i) => setOpened(ref(i) === opened ? null : ref(i)) }}>
      <Selection.Provider value={selection}>
      {issues === null ? (
        <div className="rows loading" />
      ) : shown.length === 0 ? (
        <div className="empty">{all.length > 0 ? 'No matching issues.' : status === 'open' ? empty : status === 'auto' ? 'spar has not put anything aside.' : `No ${status} issues.`}</div>
      ) : grouped ? (
        <FixRows fixes={fixes} issues={shown} openFix={openFix} />
      ) : (
        <IssueRows issues={shown} showAsset={!!fixes} />
      )}
      </Selection.Provider>
      </Opened.Provider>
      {current && (
        <SidePanel title={current.title} position={at >= 0 ? `${at + 1} of ${inOrder.length}` : ''} onMove={{ up: step(-1), down: step(1) }} onClose={close}>
          <IssueDetail key={opened} issue={current} />
        </SidePanel>
      )}
      {picked.length > 0 && <BulkBar issues={picked} total={choices.length} status={status} onAll={() => selection.set(choices, true)} onClear={() => setTicked(new Set())} />}
    </div>
  );
}

const STANDING = [
  ['ignored', 'ignored'],
  ['auto', 'auto-ignored'],
  ['fixed', 'fixed'],
] as const;

/** Every issue in scope as one bar: open by severity, then ignored, then fixed. Filters never change it; its legend leads to them. */
function StandingBar({ standing, severity, onSeverity, onStatus }: { standing: Standing; severity: Severity | null; onSeverity: (s: Severity) => void; onStatus: (s: IssueView) => void }) {
  const settled = { ignored: standing.ignored, auto: standing.autoIgnored, fixed: standing.fixed };
  const parts = [
    ...SEVERITIES.map((s) => ({ id: s as string, label: s as string, n: standing.open[s] ?? 0, on: s === severity, go: () => onSeverity(s) })),
    ...STANDING.map(([id, label]) => ({ id: id as string, label: label as string, n: settled[id], on: false, go: () => onStatus(id) })),
  ].filter((p) => p.n > 0);
  if (parts.length === 0) return null;
  return (
    <div className="standing">
      <div className="standing-bar" aria-hidden="true">
        {parts.map((p) => (
          <span key={p.id} className={`sev-fill-${p.id}`} style={{ flexGrow: p.n }} title={`${p.n} ${p.label}`} onClick={p.go} />
        ))}
      </div>
      <ul>
        {parts.map((p) => (
          <li key={p.id}>
            <button className={p.on ? 'on' : ''} aria-pressed={p.on} onClick={p.go}>
              <i className={`sev-fill-${p.id}`} />
              {p.n} {p.label}
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

export const PLURAL: Record<AssetType, [one: string, many: string]> = {
  repository: ['repository', 'Repositories'],
  domain: ['domain', 'Domains'],
  host: ['server', 'Servers'],
  image: ['image', 'Images'],
  cloud_account: ['cloud account', 'Cloud accounts'],
};

/** Where a fix applies: the asset when it is one, else how many of what. Then whose projects they are. */
export function FixScope({ fix }: { fix: Pick<Fix, 'assets' | 'projects' | 'file'> }) {
  const types = new Set(fix.assets.map((a) => a.type));
  const [first] = fix.assets;
  const names = fix.projects.map((p) => p.name);
  return (
    <>
      <span className="where">
        {types.size === 1 && <AssetIcon type={first.type} id={fix.assets.length === 1 ? first.id : undefined} size={13} />}
        {fix.assets.length === 1 ? first.name : `${fix.assets.length} ${types.size === 1 ? PLURAL[first.type][1].toLowerCase() : 'assets'}`}
      </span>
      {fix.file && <code>{fix.file}</code>}
      {names.length > 0 && <span title={names.join(', ')}>{names.length > 3 ? `${names.slice(0, 2).join(', ')} and ${names.length - 2} more projects` : names.join(', ')}</span>}
    </>
  );
}

function FixRows({ fixes, issues, openFix }: { fixes: Fix[]; issues: Issue[]; openFix: string | null }) {
  const byRef = new Map(issues.map((i) => [ref(i), i]));
  return (
    <ul className="rows issues">
      {fixes.map((fix) => {
        // Filters apply to issues; a fix shows with those that are left.
        const left = fix.issues.map((r) => byRef.get(r)).filter((i): i is Issue => !!i);
        return left.length > 0 && <FixRow key={fix.key} fix={fix} issues={left} initiallyOpen={fix.key === openFix} />;
      })}
    </ul>
  );
}

function FixRow({ fix, issues, initiallyOpen }: { fix: Fix; issues: Issue[]; initiallyOpen: boolean }) {
  const [open, setOpen] = useState(initiallyOpen);
  const { leaving } = useDecisions();
  const row = useLeaving(issues.every((i) => leaving.has(ref(i))));
  // Arriving from the overview: bring the fix that was clicked into view.
  useEffect(() => void (initiallyOpen && row.current?.scrollIntoView({ block: 'center' })), [initiallyOpen, row]);
  return (
    <li ref={row} className={open ? 'issue open' : 'issue'}>
      <Pick issues={issues.filter(selectable)} label={fix.title} />
      <button className="issue-head" onClick={() => setOpen(!open)} aria-expanded={open}>
        <Sev severity={fix.severity} />
        <span className="issue-main">
          <span className="issue-title">
            {inline(fix.title)}
            {fix.knownExploited && <span className="tag kev">exploited</span>}
          </span>
          <span className="issue-meta">
            <FixScope fix={fix} />
          </span>
        </span>
        <span className="issue-age">{issues.length > 1 && `${issues.length} issues`}</span>
      </button>
      {open && (
        <div className="fix-issues">
          {fix.command && (
            <div className="fix-command">
              <pre>{fix.command}</pre>
              <CopyButton className="secondary small" text={() => fix.command!} label="Copy" title="Copy the command" />
              <p className="hint">Run it in the repository’s root, then commit. If a package is still listed after the next scan, another package holds it back: upgrade that one.</p>
            </div>
          )}
          <CopyButton className="secondary small" text={() => promptFor(issues)} label={issues.length === 1 ? PROMPT_LABEL : `Copy prompt for all ${issues.length}`} title="Everything spar knows about them, for your own AI coding agent" />
          <IssueRows issues={issues} showAsset />
        </div>
      )}
    </li>
  );
}

function IssueRows({ issues, showAsset }: { issues: Issue[]; showAsset: boolean }) {
  return (
    <ul className="rows issues">
      {issues.map((issue) => (
        <IssueRow key={ref(issue)} issue={issue} showAsset={showAsset} />
      ))}
    </ul>
  );
}

function IssueRow({ issue, showAsset }: { issue: Issue; showAsset: boolean }) {
  const { opened, open: show } = useContext(Opened);
  const open = opened === ref(issue);
  const [first] = issue.findings;
  const row = useLeaving(useDecisions().leaving.has(ref(issue)));
  return (
    <li ref={row} className={open ? 'issue current' : 'issue'}>
      <Pick issues={selectable(issue) ? [issue] : []} label={issue.title} />
      <button className="issue-head" onClick={() => show(issue)} aria-expanded={open}>
        <Sev severity={issue.severity} />
        <span className="issue-main">
          <span className="issue-title">
            {inline(issue.title)}
            {issue.knownExploited && <span className="tag kev">exploited</span>}
          </span>
          <span className="issue-meta">
            {showAsset && (
              <span className="where">
                <AssetIcon type={issue.asset.type} id={issue.asset.id} size={13} />
                {issue.asset.name}
              </span>
            )}
            <span>{KIND[issue.kind]}</span>
            {issue.autoReason && <span className="tag">{AUTO_LABEL[issue.autoReason]}</span>}
            {first.status === 'open' && issue.findings.some((f) => f.reopenedAt) && <span className="warn-text">came back</span>}
            {first.status === 'open' && first.goneAt && <span>{onlyInHistory(first) ? 'only in git history' : 'no longer in the code'}</span>}
            {isMarkedFixed(issue) && <span>{issue.kind === 'secret' ? 'marked fixed' : 'marked fixed, waiting for a scan'}</span>}
            {issue.file && (
              <code>
                {issue.file}
                {issue.line ? `:${issue.line}` : ''}
              </code>
            )}
            {issue.upgradeTo && <span className="fix-hint">upgrade to {issue.upgradeTo}</span>}
          </span>
        </span>
        <span className="issue-age">{ago(first.status === 'fixed' && first.fixedAt ? first.fixedAt : firstSeen(issue))}</span>
      </button>
    </li>
  );
}

function IssueDetail({ issue }: { issue: Issue }) {
  // Said about the package's previous version, and to be confirmed for this one: the dialog starts from it.
  const before = issue.findings.find((f) => f.status === 'open' && f.justification);
  const [ignoring, setIgnoring] = useState(false);
  const [fixing, setFixing] = useState(false);
  const { attempt, busy } = useDecisions();
  const waiting = busy.has(ref(issue));
  const back = issue.findings.find((f) => f.status === 'open' && f.reopenedAt);
  const [first] = issue.findings;
  const expired = issue.findings.find((f) => f.status === 'open' && f.ignoredUntil);
  const exploited = issue.findings.find((f) => f.status === 'open' && f.autoIgnored);
  const pkg = issue.kind === 'dependency' ? first.details : null;
  return (
    <div className="issue-detail">
      <header className="panel-head">
        <span className="issue-meta">
          <Sev severity={issue.severity} />
          {issue.knownExploited && <span className="tag kev">exploited</span>}
          <a className="where" href={`#/assets/${issue.asset.id}`}>
            <AssetIcon type={issue.asset.type} id={issue.asset.id} size={13} />
            {issue.asset.name}
          </a>
          <span>{KIND[issue.kind]}</span>
          {issue.file && (
            <code>
              {issue.file}
              {issue.line ? `:${issue.line}` : ''}
            </code>
          )}
        </span>
        <h2>{inline(issue.title)}</h2>
        {issue.attribution && <p className="hint">Attributed here because {issue.attribution}</p>}
      </header>
      {issue.autoReason && (
        <p className="aside-note">
          Auto-ignored. {AUTO_WHY[issue.autoReason]}{' '}
          <button className="link" disabled={waiting} onClick={() => attempt(keeping([issue], true))}>
            Move to Open
          </button>
        </p>
      )}
      {first.status === 'open' && issue.findings.some((f) => f.keepOpen) && (
        <p className="hint">
          Kept open, so spar never puts it aside.{' '}
          <button className="link" disabled={waiting} onClick={() => attempt(keeping([issue], false))}>
            Let spar decide
          </button>
        </p>
      )}
      {back && (
        <p className="hint warn-text">
          {back.markedFixedAt ? `Marked fixed ${ago(back.markedFixedAt)}, but a scan ${ago(back.reopenedAt!)} ${issue.kind === 'secret' ? 'found it in the code' : 'still found it'}.` : `This was fixed before, and came back ${ago(back.reopenedAt!)}.`}
          {back.fixedNote && (
            <>
              {' '}
              The note was: <Note text={back.fixedNote} />
            </>
          )}
        </p>
      )}
      {first.status === 'open' && first.goneAt && (
        <p className="hint warn-text">
          {onlyInHistory(first) ? 'Only in git history.' : `A scan ${ago(first.goneAt)} no longer found it in the code${first.details.history ? ', but it is still in git history' : ''}.`}
          {first.details.history && (
            <>
              {' '}
              It was first committed in <code>{first.details.history.commit.slice(0, 7)}</code>
              {first.details.history.date && ` on ${date(first.details.history.date)}`}.
            </>
          )}{' '}
          It works until it is replaced and revoked. Was that done? Then mark it fixed.
        </p>
      )}
      {expired && (
        <p className="hint warn-text">
          Ignored until {date(expired.ignoredUntil!)}, which has passed. The reason was: <em>{expired.ignoredReason}</em>
        </p>
      )}
      {exploited && (
        <p className="hint warn-text">
          You ignore later vulnerabilities in {String(pkg?.package)} here, but this one is now exploited in the wild. The reason was: <em>{exploited.ignoredReason}</em>
        </p>
      )}
      {before && (
        <p className="hint">
          You marked {String(pkg?.package)} as not affecting you before its version changed. Check that it still holds for {pkg?.installedVersion}, then{' '}
          <button className="link" onClick={() => setIgnoring(true)}>
            confirm it
          </button>
          .
        </p>
      )}
      {first.status === 'fixed' && first.fixedNote && (
        <p className="hint">
          How it was fixed: <Note text={first.fixedNote} />
        </p>
      )}
      {pkg ? <VulnerabilityDetail issue={issue} /> : <FindingDetail finding={first} />}
      <footer className="issue-actions">
        <span className="hint">
          first seen {ago(firstSeen(issue))}
          {first.fixedAt && ` · ${isMarkedFixed(issue) ? 'marked fixed' : 'fixed'} ${ago(first.fixedAt)}`}
        </span>
        {first.status !== 'fixed' && <CopyButton className="secondary small" text={() => promptFor([issue])} label={PROMPT_LABEL} title="Everything spar knows about it, for your own AI coding agent" />}
        {first.status === 'open' && (
          <button className="secondary small" disabled={waiting} onClick={() => setFixing(true)}>
            Mark fixed…
          </button>
        )}
        {first.status === 'open' && (
          <button className="secondary small" disabled={waiting} onClick={() => setIgnoring(true)}>
            Ignore…
          </button>
        )}
        {isMarkedFixed(issue) && (
          <button className="secondary small" disabled={waiting} onClick={() => attempt(reopening([issue]))}>
            Reopen
          </button>
        )}
        {first.status === 'ignored' && (
          <span className="ignored">
            <span>
              {first.justification ? `Not affected, ${JUSTIFICATION_LABEL[first.justification]}: ` : `Ignored${first.ignoredUntil ? ` until ${date(first.ignoredUntil)}` : ''}${first.ignoreRuleId ? (pkg ? `, with any new vulnerability in ${String(pkg.package)} here` : ', with whatever else this rule finds here') : ''}: `}
              <em>{first.ignoredReason}</em>
            </span>
            <button className="ghost small" disabled={waiting} onClick={() => attempt(reopening([issue]))}>
              {first.ignoreRuleId ? 'Stop ignoring' : 'Reopen'}
            </button>
          </span>
        )}
      </footer>
      {fixing && <MarkFixedDialog issues={[issue]} onClose={() => setFixing(false)} />}
      {ignoring && <IgnoreDialog issues={[issue]} onClose={() => setIgnoring(false)} />}
    </div>
  );
}

/** What a code, secret, infrastructure, web or server finding says: what, why, how to fix. */
function FindingDetail({ finding: f }: { finding: Finding }) {
  const d = f.details;
  // The title is often the message's first sentence, and stands right above.
  const message = d.message?.startsWith(f.title) ? d.message.slice(f.title.length).trim() : d.message;
  return (
    <>
      {(message || d.why || d.severityNote) && (
        <section>
          <h3>What this means</h3>
          {message && <p>{inline(message)}</p>}
          {d.why && <Prose text={d.why} />}
          {d.severityNote && <p className="hint">{d.severityNote}</p>}
        </section>
      )}
      {d.foundAt && (
        <section>
          <h3>Where it is</h3>
          <p className="mono">{d.foundAt}</p>
        </section>
      )}
      {(d.snippet || d.locations) && (
        <section>
          <h3>{f.goneAt ? 'Where it was' : 'Where it is'}</h3>
          {d.snippet && (
            <>
              <p className="mono hint">
                {f.file}
                {f.line ? `:${f.line}` : ''}
              </p>
              <pre>{d.snippet}</pre>
            </>
          )}
          {d.locations && <p>{d.locations.map((l) => `${l.file}${l.line ? `:${l.line}` : ''}`).join(', ')}</p>}
        </section>
      )}
      {(d.fix || d.resolution || d.locations) && (
        <section>
          <h3>How to fix it</h3>
          {d.locations && <p>Replace the secret with a new one and revoke this one. Removing it from the code does not make it safe.</p>}
          {d.resolution && <p>{inline(d.resolution)}</p>}
          {d.fix && <Prose text={d.fix} />}
        </section>
      )}
      <p className="hint mono">{[f.ruleId, ...(d.cwe ?? [])].join(' · ')}</p>
    </>
  );
}
