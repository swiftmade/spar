import { type FormEvent, type ReactNode, useCallback, useState } from 'react';
import { api, type AssetType, type Finding, type FindingStatus, type Fix, type Issue, type ProjectRef, type Severity } from './api';
import { ago } from './health';
import { AssetIcon, inline, Prose, SEVERITIES, Sev } from './primitives';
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
  if (error) return <p className="notice bad">{error.message}</p>;
  const all = issues ?? [];
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, all.filter((i) => i.severity === s).length])) as Record<Severity, number>;
  const types = [...new Set(all.map((i) => i.asset.type))];
  const active = status === 'open' ? focus : null;
  const shown = all.filter(
    (i) => (severities.length === 0 || severities.includes(i.severity)) && (!type || i.asset.type === type) && (active !== 'new' || i.isNew) && (active !== 'urgent' || isUrgent(i)),
  );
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
              <button key={s} role="tab" aria-selected={s === status} className={s === status ? 'on' : ''} onClick={() => onStatus(s)}>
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
      {issues === null ? (
        <div className="rows loading" />
      ) : shown.length === 0 ? (
        <div className="empty">{status === 'open' && all.length === 0 ? empty : `No ${status === 'open' ? 'matching' : status} issues.`}</div>
      ) : grouped ? (
        <FixRows fixes={fixes} issues={shown} openFix={openFix} />
      ) : (
        <IssueRows issues={shown} showAsset={!!fixes} />
      )}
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

function IssueDetail({ issue }: { issue: Issue }) {
  const [reason, setReason] = useState('');
  // Ignore and Reopen act on the whole issue: every CVE of a package together.
  const ignore = useAction(() => api.ignoreIssue(issue.asset.id, issue.key, reason));
  const reopen = useAction(() => api.reopenIssue(issue.asset.id, issue.key));
  const [first] = issue.findings;
  const pkg = issue.kind === 'dependency' ? first.details : null;
  const error = ignore.error ?? reopen.error;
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
          <ul className="vulns">
            {issue.findings.map((f) => (
              <li key={f.id}>
                <Sev severity={f.severity} />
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
      <footer className="issue-actions">
        <span className="hint">
          first seen {ago(firstSeen(issue))}
          {first.fixedAt && ` · fixed ${ago(first.fixedAt)}`}
        </span>
        {first.status === 'ignored' ? (
          <span className="ignored">
            Ignored: <em>{first.ignoredReason}</em>
            <button className="ghost small" disabled={reopen.isPending} onClick={() => reopen.mutate()}>
              Reopen
            </button>
          </span>
        ) : (
          first.status === 'open' && (
            <form
              className="inline"
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                ignore.mutate();
              }}
            >
              <input placeholder="Why ignore it?" value={reason} onChange={(e) => setReason(e.target.value)} required minLength={3} />
              <button className="secondary small" disabled={ignore.isPending}>
                {pkg && issue.findings.length > 1 ? 'Ignore package' : 'Ignore'}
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
      {d.aiPrompt && <AiPrompt prompt={d.aiPrompt} />}
      {d.severityNote && <p className="hint">{d.severityNote}</p>}
      <p className="hint mono">
        {[f.ruleId, ...(d.advisories && d.advisories.length > 1 ? d.advisories : []), ...(d.cwe ?? [])].join(' · ')}
      </p>
    </>
  );
}

function AiPrompt({ prompt }: { prompt: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <details className="ai-prompt">
      <summary>
        Prompt for a coding agent
        <button
          className="ghost small"
          onClick={(e) => {
            e.preventDefault();
            void navigator.clipboard.writeText(prompt).then(() => {
              setCopied(true);
              setTimeout(() => setCopied(false), 1500);
            });
          }}
        >
          {copied ? 'Copied' : 'Copy'}
        </button>
      </summary>
      <pre>{prompt}</pre>
    </details>
  );
}
