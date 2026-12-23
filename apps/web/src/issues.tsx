import { createContext, type FormEvent, type ReactNode, useCallback, useContext, useState } from 'react';
import { api, type AssetType, type Finding, type FindingStatus, type Fix, type Issue, type Justification, type ProjectRef, type Severity } from './api';
import { ago } from './health';
import { AssetIcon, CopyButton, inline, Prose, SEVERITIES, Sev } from './primitives';
import { promptFor } from './prompt';
import { useAction, useAsset, useProjectIssues } from './queries';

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
const ref = (i: Issue) => `${i.asset.id}:${i.key}`;

const PROMPT_LABEL = 'Copy prompt for AI agent';

/** Fixed because someone said so, which no scan has confirmed yet. */
const isMarkedFixed = (i: Issue) => i.findings.some((f) => f.status === 'fixed' && f.markedFixedAt);
/** What can be decided from a list: anything open or ignored; of the fixed, only what a person marked so. */
const selectable = (i: Issue) => i.findings[0].status !== 'fixed' || isMarkedFixed(i);

/** Which issues are ticked, by ref. Ticking a fix ticks its issues. */
const Selection = createContext<{ selected: ReadonlySet<string>; set: (issues: Issue[], on: boolean) => void }>({ selected: new Set(), set: () => undefined });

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
function BulkBar({ issues, total, status, onAll, onClear }: { issues: Issue[]; total: number; status: FindingStatus; onAll: () => void; onClear: () => void }) {
  const [ignoring, setIgnoring] = useState(false);
  const [reason, setReason] = useState('');
  const decide = useAction((decision: Parameters<typeof api.decide>[1]) => api.decide(issues.map((i) => ({ assetId: i.asset.id, key: i.key })), decision));
  const act = (decision: Parameters<typeof api.decide>[1]) => decide.mutate(decision, { onSuccess: onClear });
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
      {ignoring ? (
        <form
          className="inline"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            act({ action: 'ignore', reason });
          }}
        >
          <input autoFocus placeholder={issues.length === 1 ? 'Why ignore it?' : 'Why ignore them?'} value={reason} onChange={(e) => setReason(e.target.value)} onKeyDown={(e) => e.key === 'Escape' && setIgnoring(false)} required minLength={3} maxLength={500} />
          <button className="secondary small" disabled={decide.isPending}>
            Ignore {issues.length}
          </button>
          <button type="button" className="ghost small" onClick={() => setIgnoring(false)}>
            Cancel
          </button>
        </form>
      ) : (
        <span className="actions">
          <CopyButton className="secondary small" text={() => promptFor(issues)} label={PROMPT_LABEL} />
          {status === 'open' ? (
            <>
              <button className="secondary small" onClick={() => setIgnoring(true)}>
                Ignore…
              </button>
              <button className="secondary small" disabled={decide.isPending} title={MARK_FIXED_HINT} onClick={() => act({ action: 'fixed' })}>
                Mark fixed
              </button>
            </>
          ) : (
            <button className="secondary small" disabled={decide.isPending} onClick={() => act({ action: 'reopen' })}>
              Reopen
            </button>
          )}
        </span>
      )}
      {decide.error && <p className="notice bad">{decide.error.message}</p>}
    </div>
  );
}

const MARK_FIXED_HINT = 'The next scan checks it: if the problem is still there, it opens again.';

export type Focus = 'urgent' | 'new' | null;

/** The issues of a project, the unassigned assets, or everything: grouped by fix, or one by one. */
export function ScopeIssues({ scope, empty, focus = null, openFix = null }: { scope: ProjectRef; empty: ReactNode; focus?: Focus; openFix?: string | null }) {
  const [status, setStatus] = useState<FindingStatus>('open');
  const query = useProjectIssues(scope, status);
  return (
    <IssueQueue
      issues={query.data?.issues ?? null}
      fixes={query.data?.fixes.map((f) => ({ ...f, projects: f.projects.filter((p) => p.id !== scope) })) ?? []} // on a project's page, name only the others it touches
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
  const [status, setStatus] = useState<FindingStatus>('open');
  const query = useAsset(assetId, status);
  return <IssueQueue issues={query.data?.issues ?? null} error={query.error} status={status} onStatus={setStatus} empty={empty} />;
}

/**
 * Issues, worst first (exploited in the wild, then severity), with a bar of how they spread by severity, which filters. Across
 * assets they come grouped by fix; within one asset, one by one. Rows open in place.
 */
function IssueQueue({
  issues,
  fixes,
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
  error: Error | null;
  status: FindingStatus;
  onStatus: (s: FindingStatus) => void;
  empty: ReactNode;
  initialFocus?: Focus;
  openFix?: string | null;
}) {
  const [severities, setSeverities] = useState<Severity[]>([]);
  const [type, setType] = useState<AssetType | null>(null);
  const [focus, setFocus] = useState<Focus>(initialFocus);
  const [byFix, setByFix] = useState(true);
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set());
  if (error) return <p className="notice bad">{error.message}</p>;
  const all = issues ?? [];
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, all.filter((i) => i.severity === s).length])) as Record<Severity, number>;
  const types = [...new Set(all.map((i) => i.asset.type))];
  const active = status === 'open' ? focus : null;
  const shown = all.filter(
    (i) => (severities.length === 0 || severities.includes(i.severity)) && (!type || i.asset.type === type) && (active !== 'new' || i.isNew) && (active !== 'urgent' || isUrgent(i)),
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
  const toggle = (s: Severity) => setSeverities(severities.includes(s) ? severities.filter((x) => x !== s) : [...severities, s]);
  const grouped = !!fixes && byFix && status === 'open';
  const focusButton = (f: Exclude<Focus, null>, label: string) => (
    <button className={active === f ? 'link on' : 'link'} aria-pressed={active === f} onClick={() => setFocus(active === f ? null : f)}>
      {active === f ? `Only ${label} · show all` : label}
    </button>
  );

  return (
    <div className="queue">
      <div className="queue-bar">
        <div className="queue-modes">
          <div className="segmented" role="tablist" aria-label="Status">
            {(['open', 'fixed', 'ignored'] as const).map((s) => (
              <button key={s} role="tab" aria-selected={s === status} className={s === status ? 'on' : ''} onClick={() => (setTicked(new Set()), onStatus(s))}>
                {s[0].toUpperCase() + s.slice(1)}
              </button>
            ))}
          </div>
          {fixes && status === 'open' && all.length > 0 && (
            <button className="ghost small" onClick={() => setByFix(!byFix)}>
              {byFix ? 'Show one by one' : 'Group by fix'}
            </button>
          )}
        </div>
        {all.length > 0 && (
          <div className="filters" aria-label="Filter">
            <div className="sev-bar">
              {SEVERITIES.filter((s) => counts[s]).map((s) => (
                <button
                  key={s}
                  className={`sev-fill-${s} ${severities.length && !severities.includes(s) ? 'off' : ''}`}
                  style={{ flexGrow: counts[s] }}
                  aria-pressed={severities.includes(s)}
                  aria-label={`${counts[s]} ${s}`}
                  title={`${counts[s]} ${s}`}
                  onClick={() => toggle(s)}
                />
              ))}
            </div>
            {types.length > 1 && (
              <select className="filter-select" value={type ?? ''} onChange={(e) => setType((e.target.value || null) as AssetType | null)} aria-label="Filter by asset type">
                <option value="">All assets</option>
                {types.map((t) => (
                  <option key={t} value={t}>
                    {PLURAL[t][1]}
                  </option>
                ))}
              </select>
            )}
          </div>
        )}
      </div>
      {status === 'open' && (urgent > 0 || fresh > 0) && (
        <p className="queue-news">
          {urgent > 0 && focusButton('urgent', `${urgent} critical or exploited`)}
          {urgent > 0 && fresh > 0 && ' · '}
          {fresh > 0 && focusButton('new', `${fresh} new this week`)}
        </p>
      )}
      <Selection.Provider value={selection}>
      {issues === null ? (
        <div className="rows loading" />
      ) : shown.length === 0 ? (
        <div className="empty">{status === 'open' && all.length === 0 ? empty : `No ${status === 'open' ? 'matching' : status} issues.`}</div>
      ) : grouped ? (
        <FixRows fixes={fixes} issues={shown} openFix={openFix} />
      ) : (
        <IssueRows issues={shown} showAsset={!!fixes} />
      )}
      </Selection.Provider>
      {picked.length > 0 && <BulkBar issues={picked} total={choices.length} status={status} onAll={() => selection.set(choices, true)} onClear={() => setTicked(new Set())} />}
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
export function FixScope({ fix }: { fix: Pick<Fix, 'assets' | 'projects'> }) {
  const types = new Set(fix.assets.map((a) => a.type));
  const [first] = fix.assets;
  const names = fix.projects.map((p) => p.name);
  return (
    <>
      <span className="where">
        {types.size === 1 && <AssetIcon type={first.type} id={fix.assets.length === 1 ? first.id : undefined} size={13} />}
        {fix.assets.length === 1 ? first.name : `${fix.assets.length} ${types.size === 1 ? PLURAL[first.type][1].toLowerCase() : 'assets'}`}
      </span>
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
  // Arriving from the overview: bring the fix that was clicked into view.
  const reveal = useCallback((el: HTMLLIElement | null) => void (initiallyOpen && el?.scrollIntoView({ block: 'center' })), [initiallyOpen]);
  return (
    <li ref={reveal} className={open ? 'issue open' : 'issue'}>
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
  const [open, setOpen] = useState(false);
  const [first] = issue.findings;
  return (
    <li className={open ? 'issue open' : 'issue'}>
      <Pick issues={selectable(issue) ? [issue] : []} label={issue.title} />
      <button className="issue-head" onClick={() => setOpen(!open)} aria-expanded={open}>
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
            {first.status === 'open' && issue.findings.some((f) => f.reopenedAt) && <span className="warn-text">came back</span>}
            {isMarkedFixed(issue) && <span>marked fixed, waiting for a scan</span>}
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
      {open && <IssueDetail issue={issue} />}
    </li>
  );
}

const JUSTIFICATION_LABEL: Record<Justification, string> = {
  code_not_present: 'the vulnerable code isn’t in what we ship',
  code_not_reachable: 'the vulnerable code is never called',
  requires_configuration: 'it needs a setting we don’t use',
  requires_dependency: 'it needs a package we don’t have',
  requires_environment: 'it needs an environment we don’t run in',
  protected_by_compiler: 'the compiler prevents it',
  protected_at_runtime: 'the runtime prevents it',
  protected_at_perimeter: 'a firewall or proxy blocks it',
  protected_by_mitigating_control: 'another protection stops it',
};

function IssueDetail({ issue }: { issue: Issue }) {
  // Said about the package's previous version, and to be confirmed for this one: the form starts from it.
  const before = issue.findings.find((f) => f.status === 'open' && f.justification);
  const [reason, setReason] = useState(before?.ignoredReason ?? '');
  const [justification, setJustification] = useState<Justification | ''>(before?.justification ?? '');
  const [affecting, setAffecting] = useState<number[]>(before ? issue.findings.filter((f) => !f.justification).map((f) => f.id) : []);
  const chosen = issue.findings.filter((f) => !affecting.includes(f.id)).map((f) => f.id);
  const [ignoring, setIgnoring] = useState(!!before);
  const canPick = ignoring && justification !== '' && issue.findings.length > 1;
  // Ignore and Reopen act on every CVE of a package together, but "not affected" can be true of only some.
  const ignore = useAction(() => api.ignoreIssue(issue.asset.id, issue.key, { reason, ...(justification ? { justification, findings: chosen } : {}) }));
  const target = [{ assetId: issue.asset.id, key: issue.key }];
  const reopen = useAction(() => api.decide(target, { action: 'reopen' }));
  const markFixed = useAction(() => api.decide(target, { action: 'fixed' }));
  const back = issue.findings.find((f) => f.status === 'open' && f.reopenedAt);
  const [first] = issue.findings;
  const pkg = issue.kind === 'dependency' ? first.details : null;
  const error = ignore.error ?? reopen.error ?? markFixed.error;
  return (
    <div className="issue-detail">
      {issue.attribution && <p className="hint">Attributed here because {issue.attribution}</p>}
      {pkg ? (
        <>
          <p>
            <code>{String(pkg.package)}</code> {pkg.installedVersion} has {issue.findings.length === 1 ? 'a known vulnerability' : `${issue.findings.length} known vulnerabilities`}.{' '}
            {issue.upgradeTo ? (
              <>
                Upgrading to <code>{issue.upgradeTo}</code> fixes {issue.findings.length === 1 ? 'it' : 'all of them'}.
              </>
            ) : (
              'At least one has no fixed version yet.'
            )}
          </p>
          <ul className={canPick && first.status === 'open' ? 'vulns pick' : 'vulns'}>
            {issue.findings.map((f) => (
              <li key={f.id}>
                <Sev severity={f.severity} />
                {canPick && f.status === 'open' && (
                  <input
                    type="checkbox"
                    aria-label={`${f.ruleId} doesn’t affect us`}
                    checked={!affecting.includes(f.id)}
                    onChange={(e) => setAffecting(e.target.checked ? affecting.filter((id) => id !== f.id) : [...affecting, f.id])}
                  />
                )}
                {f.details.url ? <a href={f.details.url}>{f.ruleId}</a> : <span>{f.ruleId}</span>}
                <span className="vuln-title">{inline(f.title)}</span>
                <span className="hint">
                  {f.knownExploited && <span className="kev-text">exploited · </span>}
                  {f.epss !== null && f.epss >= 0.01 && `${Math.round(f.epss * 100)}% likely exploited · `}
                  {f.details.fixedVersion ? `fixed in ${f.details.fixedVersion}` : 'no fix yet'}
                </span>
              </li>
            ))}
          </ul>
        </>
      ) : (
        <FindingDetail finding={first} />
      )}
      {back && (
        <p className="hint warn-text">
          {back.markedFixedAt ? `Marked fixed ${ago(back.markedFixedAt)}, but a scan ${ago(back.reopenedAt!)} still found it.` : `This was fixed before, and came back ${ago(back.reopenedAt!)}.`}
        </p>
      )}
      {before && (
        <p className="hint">
          You marked {String(pkg?.package)} as not affecting you before its version changed. Check that it still holds for {pkg?.installedVersion}.
        </p>
      )}
      <footer className="issue-actions">
        <span className="hint">
          first seen {ago(firstSeen(issue))}
          {first.fixedAt && ` · ${isMarkedFixed(issue) ? 'marked fixed' : 'fixed'} ${ago(first.fixedAt)}`}
        </span>
        {first.status !== 'fixed' && <CopyButton className="secondary small" text={() => promptFor([issue])} label={PROMPT_LABEL} title="Everything spar knows about it, for your own AI coding agent" />}
        {first.status === 'open' && (
          <button className="secondary small" disabled={markFixed.isPending} title={MARK_FIXED_HINT} onClick={() => markFixed.mutate()}>
            Mark fixed
          </button>
        )}
        {first.status === 'open' && (
          <button className="secondary small" aria-expanded={ignoring} onClick={() => setIgnoring(!ignoring)}>
            Ignore…
          </button>
        )}
        {isMarkedFixed(issue) && (
          <button className="secondary small" disabled={reopen.isPending} onClick={() => reopen.mutate()}>
            Reopen
          </button>
        )}
        {first.status === 'ignored' ? (
          <span className="ignored">
            <span>
              {first.justification ? `Not affected, ${JUSTIFICATION_LABEL[first.justification]}: ` : 'Ignored: '}
              <em>{first.ignoredReason}</em>
            </span>
            <button className="ghost small" disabled={reopen.isPending} onClick={() => reopen.mutate()}>
              Reopen
            </button>
          </span>
        ) : (
          first.status === 'open' &&
          ignoring && (
            <form
              className="inline"
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                ignore.mutate();
              }}
            >
              {pkg && issue.asset.type === 'repository' && (
                <select value={justification} onChange={(e) => setJustification(e.target.value as Justification | '')} aria-label="Kind of reason">
                  <option value="">We accept the risk, or another reason</option>
                  <optgroup label="It doesn’t affect us, because">
                    {Object.entries(JUSTIFICATION_LABEL).map(([id, label]) => (
                      <option key={id} value={id}>
                        {label[0].toUpperCase() + label.slice(1)}
                      </option>
                    ))}
                  </optgroup>
                </select>
              )}
              <input placeholder={justification ? 'How do you know? Goes in the VEX' : 'Why ignore it?'} value={reason} onChange={(e) => setReason(e.target.value)} required minLength={3} maxLength={500} />
              <button className="secondary small" disabled={ignore.isPending || (canPick && chosen.length === 0)}>
                {justification ? (canPick ? `Not affected by ${chosen.length} of ${issue.findings.length}` : 'Not affected') : pkg && issue.findings.length > 1 ? 'Ignore package' : 'Ignore'}
              </button>
            </form>
          )
        )}
      </footer>
      {error && <p className="notice bad">{error.message}</p>}
    </div>
  );
}

/** What a code, secret, infrastructure, web or server finding says: what, why, how to fix. */
function FindingDetail({ finding: f }: { finding: Finding }) {
  const d = f.details;
  return (
    <>
      {d.message && <p>{inline(d.message)}</p>}
      {d.why && <Prose text={d.why} />}
      {d.resolution && <p className="hint">{d.resolution}</p>}
      {d.snippet && <pre>{d.snippet}</pre>}
      {d.locations && (
        <p>
          Found in {d.locations.map((l) => `${l.file}${l.line ? `:${l.line}` : ''}`).join(', ')}. <strong>Rotate it:</strong> removing a leaked secret from the code does not make it safe.
        </p>
      )}
      {d.fix && (
        <div className="fix">
          <h4>How to fix</h4>
          <Prose text={d.fix} />
        </div>
      )}
      {d.severityNote && <p className="hint">{d.severityNote}</p>}
      <p className="hint mono">
        {[f.ruleId, ...(d.advisories && d.advisories.length > 1 ? d.advisories : []), ...(d.cwe ?? [])].join(' · ')}
      </p>
    </>
  );
}
