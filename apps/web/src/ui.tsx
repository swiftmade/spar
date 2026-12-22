import { type CSSProperties, type FormEvent, type ReactNode, useState } from 'react';
import { api, type AssetType, type Finding, type FindingStatus, type Issue, type Severity, type SeverityCounts } from './api';
import { useAction } from './queries';

/** Shared pieces: severity, issues and assets look the same on every screen. */

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const KIND: Record<Finding['kind'], string> = {
  dependency: 'Dependency',
  code: 'Code',
  secret: 'Secret',
  iac: 'Infrastructure',
  web: 'Web',
  tls: 'TLS',
  dns: 'DNS',
  host: 'Server',
};

export const ASSET_LABEL: Record<AssetType, string> = {
  repository: 'Repository',
  domain: 'Domain',
  host: 'Host',
  image: 'Image',
  cloud_account: 'Cloud account',
};

export const ago = (iso: string) => {
  const minutes = Math.round((Date.now() - new Date(iso).getTime()) / 60_000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 48 * 60) return `${Math.round(minutes / 60)} h ago`;
  return `${Math.round(minutes / 1440)} days ago`;
};

export const countOf = (counts: SeverityCounts) => SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0);

/** A small glyph per asset type, drawn so it stays crisp at any size. */
export function AssetIcon({ type }: { type: AssetType }) {
  const paths: Record<AssetType, string> = {
    repository: 'M6 3h9l3 3v15H6z M9 8h6 M9 12h6 M9 16h4',
    domain: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18 M3 12h18 M12 3c3 3 3 15 0 18 M12 3c-3 3-3 15 0 18',
    host: 'M4 5h16v5H4z M4 14h16v5H4z M7 7.5h1 M7 16.5h1',
    image: 'M12 3l8 4.5v9L12 21l-8-4.5v-9z M12 12l8-4.5 M12 12v9 M12 12L4 7.5',
    cloud_account: 'M7 18a4 4 0 0 1-.5-8A6 6 0 0 1 18 9a4.5 4.5 0 0 1-.5 9z',
  };
  return (
    <svg className={`asset-icon ${type}`} width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-label={ASSET_LABEL[type]}>
      <path d={paths[type]} />
    </svg>
  );
}

/** Open issues as one bar, each severity's share in its colour, plus the counts. Empty means clean. */
export function SeverityMeter({ counts, emptyLabel = 'No open issues' }: { counts: SeverityCounts; emptyLabel?: string }) {
  const present = SEVERITIES.filter((s) => counts[s]);
  const total = present.reduce((n, s) => n + counts[s]!, 0);
  if (total === 0) {
    return (
      <span className="meter clean">
        <span className="meter-bar">
          <span className="meter-fill clean" style={{ width: '100%' }} />
        </span>
        <span className="meter-label">{emptyLabel}</span>
      </span>
    );
  }
  return (
    <span className="meter" title={present.map((s) => `${counts[s]} ${s}`).join(', ')}>
      <span className="meter-bar">
        {present.map((s) => (
          <span key={s} className={`meter-fill ${s}`} style={{ width: `${(counts[s]! / total) * 100}%` }} />
        ))}
      </span>
      <span className="meter-label">
        {present.map((s) => (
          <span key={s} className={`count ${s}`}>
            {counts[s]} <span>{s}</span>
          </span>
        ))}
      </span>
    </span>
  );
}

/** Open, fixed and ignored issues, with one tab bar; `showAsset` names each issue's asset (project views). */
export function IssueList({
  issues,
  status,
  onStatus,
  showAsset = false,
  emptyOpen,
}: {
  issues: Issue[] | null;
  status: FindingStatus;
  onStatus: (s: FindingStatus) => void;
  showAsset?: boolean;
  emptyOpen: string;
}) {
  return (
    <section className="findings-section rise" style={{ '--i': 3 } as CSSProperties}>
      <div className="segmented" role="tablist">
        {(['open', 'fixed', 'ignored'] as const).map((s) => (
          <button key={s} role="tab" aria-selected={s === status} className={s === status ? 'active' : ''} onClick={() => onStatus(s)}>
            {s[0].toUpperCase() + s.slice(1)}
          </button>
        ))}
      </div>
      {issues === null ? (
        <div className="skeleton short" />
      ) : issues.length === 0 ? (
        <div className="empty-state">
          <span className="empty-mark" aria-hidden="true">
            ✓
          </span>
          <p>{status === 'open' ? emptyOpen : `No ${status} issues.`}</p>
        </div>
      ) : (
        <ul className="findings">
          {issues.map((issue, i) => (
            <IssueRow key={`${issue.asset.id}:${issue.key}`} issue={issue} index={i} showAsset={showAsset} />
          ))}
        </ul>
      )}
    </section>
  );
}

/** One issue: a single finding, or a vulnerable package with every CVE it carries. */
function IssueRow({ issue, index, showAsset }: { issue: Issue; index: number; showAsset: boolean }) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  // Ignore and Reopen act on the whole issue: every CVE of a package together, in one request.
  const ignore = useAction(() => api.ignoreIssue(issue.asset.id, issue.key, reason));
  const reopen = useAction(() => api.reopenIssue(issue.asset.id, issue.key));
  const pending = ignore.isPending || reopen.isPending;
  const error = ignore.error ?? reopen.error;
  const [first] = issue.findings;
  const pkg = issue.kind === 'dependency' ? first.details : null;
  const status = first.status;

  return (
    <li className={`finding ${issue.severity} ${open ? 'open' : ''}`} style={{ '--i': Math.min(index, 12) } as CSSProperties}>
      <button className="finding-head" onClick={() => setOpen(!open)} aria-expanded={open}>
        <span className={`sev ${issue.severity}`}>{issue.severity}</span>
        <span className="finding-title">
          <span className="finding-text">{inline(issue.title)}</span>
          <span className="finding-where">
            {showAsset && (
              <span className="on-asset">
                <AssetIcon type={issue.asset.type} />
                {issue.asset.name}
              </span>
            )}
            <span className="kind">{KIND[issue.kind]}</span>
            {issue.file && (
              <code>
                {issue.file}
                {issue.line ? `:${issue.line}` : ''}
              </code>
            )}
            {issue.upgradeTo && <span className="upgrade">→ upgrade to {issue.upgradeTo}</span>}
          </span>
        </span>
        <span className="signals">
          {issue.knownExploited && <span className="signal kev">Exploited in the wild</span>}
          {issue.epss !== null && issue.epss >= 0.01 && <Epss value={issue.epss} />}
        </span>
        <span className="chevron" aria-hidden="true">
          ›
        </span>
      </button>
      {open && (
        <div className="finding-body">
          {issue.attribution && <p className="muted small">Attributed to this app because {issue.attribution}</p>}
          {pkg ? (
            <>
              <p>
                <code>{String(pkg.package)}</code> {pkg.installedVersion} has {issue.findings.length === 1 ? 'a known vulnerability' : `${issue.findings.length} known vulnerabilities`}.{' '}
                {issue.upgradeTo ? (
                  <>
                    Upgrading to <code className="fix">{issue.upgradeTo}</code> fixes {issue.findings.length === 1 ? 'it' : 'all of them'}.
                  </>
                ) : (
                  'At least one has no fixed version yet.'
                )}
              </p>
              <ul className="cves">
                {issue.findings.map((f) => (
                  <li key={f.id}>
                    <span className={`sev small-sev ${f.severity}`}>{f.severity}</span>
                    {f.details.url ? <a href={f.details.url}>{f.ruleId}</a> : <span>{f.ruleId}</span>}
                    <span className="cve-title">{inline(f.title)}</span>
                    {f.knownExploited && <span className="signal kev">KEV</span>}
                    {f.epss !== null && f.epss >= 0.01 && <Epss value={f.epss} />}
                    <span className="muted small">{f.details.fixedVersion ? `fixed in ${f.details.fixedVersion}` : 'no fix yet'}</span>
                  </li>
                ))}
              </ul>
            </>
          ) : (
            <FindingDetail finding={first} />
          )}
          <p className="meta-line">
            <span>first seen {ago(issue.findings.map((f) => f.firstSeenAt).sort()[0])}</span>
            {first.fixedAt && <span>fixed {ago(first.fixedAt)}</span>}
          </p>
          {status === 'ignored' ? (
            <p className="small">
              Ignored: <em>{first.ignoredReason}</em>{' '}
              <button className="ghost small" disabled={pending} onClick={() => reopen.mutate()}>
                Reopen
              </button>
            </p>
          ) : (
            status === 'open' && (
              <form
                className="inline"
                onSubmit={(e: FormEvent) => {
                  e.preventDefault();
                  ignore.mutate();
                }}
              >
                <input placeholder="Why ignore it? e.g. not reachable from our code" value={reason} onChange={(e) => setReason(e.target.value)} required minLength={3} />
                <button className="ghost" disabled={pending}>
                  {pkg && issue.findings.length > 1 ? 'Ignore package' : 'Ignore'}
                </button>
              </form>
            )
          )}
          {error && <p className="notice bad small">{error.message}</p>}
        </div>
      )}
    </li>
  );
}

export function Epss({ value }: { value: number }) {
  return (
    <span className="signal epss" title="EPSS: estimated chance of exploitation in the next 30 days">
      <span className="epss-bar">
        <span style={{ width: `${Math.max(4, value * 100)}%` }} />
      </span>
      {Math.round(value * 100)}%
    </span>
  );
}

/** What a code, secret or infrastructure finding says, and where. */
function FindingDetail({ finding: f }: { finding: Finding }) {
  const d = f.details;
  return (
    <>
      {d.message && <p>{inline(d.message)}</p>}
      {d.why && <Prose text={d.why} />}
      {d.fix && (
        <div className="fix">
          <p className="eyebrow">How to fix</p>
          <Prose text={d.fix} />
        </div>
      )}
      {d.aiPrompt && <AiPrompt prompt={d.aiPrompt} />}
      {d.resolution && <p className="muted">{d.resolution}</p>}
      {d.snippet && <pre>{d.snippet}</pre>}
      {d.locations && (
        <p className="small">
          Found in {d.locations.map((l) => `${l.file}${l.line ? `:${l.line}` : ''}`).join(', ')}.{' '}
          <strong>Rotate it:</strong> removing a leaked secret from the code does not make it safe.
        </p>
      )}
      {d.severityNote && <p className="muted small">{d.severityNote}</p>}
      <p className="meta-line">
        {d.advisories && d.advisories.length > 1 && <span>{d.advisories.join(' · ')}</span>}
        {d.cwe && d.cwe.length > 0 && <span>{d.cwe.join(' · ')}</span>}
        <span>{f.ruleId}</span>
      </p>
    </>
  );
}

/** The fix written for a coding agent (Claude Code, Cursor): copy it into one working in the repository. */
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

/**
 * The little Markdown the domain scanner's copy uses: paragraphs (lines hard-wrapped in its catalog are
 * joined), list lines, `code` and **bold**. Rendered as React elements, never as HTML.
 */
function Prose({ text }: { text: string }) {
  return (
    <div className="prose muted">
      {text
        .trim()
        .split(/\n{2,}/)
        .map((para, i) => {
          const lines = para.split('\n');
          const list = lines.every((l) => /^\s*(?:[-*]|\d+\.)\s/.test(l));
          return list ? (
            <ul key={i}>
              {lines.map((l, j) => (
                <li key={j}>{inline(l.replace(/^\s*(?:[-*]|\d+\.)\s+/, ''))}</li>
              ))}
            </ul>
          ) : (
            <p key={i}>{inline(lines.join(' '))}</p>
          );
        })}
    </div>
  );
}

function inline(text: string): ReactNode[] {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, i) =>
    part.startsWith('`') && part.endsWith('`') && part.length > 1 ? (
      <code key={i}>{part.slice(1, -1)}</code>
    ) : part.startsWith('**') && part.endsWith('**') && part.length > 3 ? (
      <strong key={i}>{part.slice(2, -2)}</strong>
    ) : (
      part
    ),
  );
}
