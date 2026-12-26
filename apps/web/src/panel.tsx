import { useQuery } from '@tanstack/react-query';
import { type ReactNode, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { api, type AutoReason, type Finding, type Issue, type Usage } from './api';
import { inline, Prose, Sev } from './primitives';
import { fixState, shortList } from './vulnerabilities';

export const AUTO_LABEL: Record<AutoReason, string> = {
  dev: 'development only',
  test: 'in tests',
  example: 'in documentation or examples',
  unlikely: 'unlikely to be exploited',
  'no-fix': 'no fix released yet',
};
export const AUTO_WHY: Record<AutoReason, string> = {
  dev: 'It is only used to build or test, so it isn’t part of what you ship.',
  test: 'It is only in test code, which doesn’t run in production.',
  example: 'It looks like a key, but it is only in documentation or example files, where keys are usually made up.',
  unlikely: 'It is low or medium severity, and the chance of an attack in the next 30 days is below 0.1%.',
  'no-fix': 'The server’s distribution hasn’t released a fix, so there is nothing to install.',
};

/** One issue at the side of the list, so the list keeps its place. Not modal: another row can be clicked. */
export function SidePanel({ title, position, onMove, onClose, children }: { title: string; position: string; onMove: { up: (() => void) | null; down: (() => void) | null }; onClose: () => void; children: ReactNode }) {
  const panel = useRef<HTMLElement>(null);
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    panel.current?.focus({ preventScroll: true });
    return () => before?.focus({ preventScroll: true });
  }, []);
  useEffect(() => {
    panel.current?.scrollTo(0, 0);
  }, [title]);
  useEffect(() => {
    // A dialog opened from here takes Escape first.
    const key = (e: KeyboardEvent) => e.key === 'Escape' && !document.querySelector('.scrim') && onClose();
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, [onClose]);
  return createPortal(
    <aside ref={panel} className="panel" tabIndex={-1} aria-label={title}>
      <header className="panel-bar">
        <button className="icon-button" aria-label="Previous issue" disabled={!onMove.up} onClick={onMove.up ?? undefined}>
          ↑
        </button>
        <button className="icon-button" aria-label="Next issue" disabled={!onMove.down} onClick={onMove.down ?? undefined}>
          ↓
        </button>
        <span className="hint">{position}</span>
        <button className="icon-button" aria-label="Close" onClick={onClose}>
          ×
        </button>
      </header>
      {children}
    </aside>,
    document.body,
  );
}

/** A vulnerable package: what the vulnerability means, whether it matters here, where it is used, how to fix it. */
export function VulnerabilityDetail({ issue }: { issue: Issue }) {
  const [chosen, setChosen] = useState(issue.findings[0].id);
  const finding = issue.findings.find((f) => f.id === chosen) ?? issue.findings[0];
  const explained = useQuery({ queryKey: ['explanations', finding.id], queryFn: () => api.explain(finding.id), staleTime: Infinity, retry: false, enabled: !!finding.vulnerabilityId });
  const e = explained.data?.explanation;
  const many = issue.findings.length > 1;
  const { listed, rest } = shortList(issue.findings);
  const upgrade = (
    <p>
      {issue.upgradeTo ? (
        <>
          Upgrade <code>{String(finding.details.package)}</code> from {finding.details.installedVersion} to <code>{issue.upgradeTo}</code>
          {many ? `, which fixes all ${issue.findings.length}.` : '.'}
        </>
      ) : (
        fixState(issue.findings)
      )}
    </p>
  );
  return (
    <>
      {rest && (
        <section>
          <h3>How to fix it</h3>
          {upgrade}
        </section>
      )}
      {many && (
        <section>
          <h3>{issue.findings.length} vulnerabilities</h3>
          <ul className="vuln-tabs">
            {listed.map((f) => (
              <li key={f.id}>
                <button aria-pressed={f.id === finding.id} className={f.id === finding.id ? 'on' : ''} onClick={() => setChosen(f.id)}>
                  <Sev severity={f.severity} />
                  <span>
                    {inline(f.title)}
                    <Facts finding={f} />
                  </span>
                </button>
              </li>
            ))}
          </ul>
          {rest && <p className="hint">{rest}</p>}
        </section>
      )}
      <section>
        <h3>What this means</h3>
        {explained.isLoading ? (
          <div className="writing">
            <span className="spinner" /> Getting an explanation…
          </div>
        ) : e ? (
          <>
            <p className="headline">{inline(e.headline)}</p>
            <p>{inline(e.what)}</p>
          </>
        ) : (
          <NoExplanation why={explained.data?.missing ?? 'failed'} error={explained.data?.error ?? explained.error?.message} title={finding.title} onRetry={() => void explained.refetch()} />
        )}
        {!many && <Facts finding={finding} />}
      </section>
      {e && (
        <section>
          <h3>Does this affect you?</h3>
          <p>{inline(e.affected)}</p>
        </section>
      )}
      <WhereUsed issue={issue} />
      {(!rest || e?.fix) && (
        <section>
          <h3>{rest ? 'Fixing this one' : 'How to fix it'}</h3>
          {!rest && upgrade}
          {e?.fix && <p>{inline(e.fix)}</p>}
        </section>
      )}
      {explained.data?.advisory && (
        <details className="advisory">
          <summary>The original advisory</summary>
          <Markdown text={explained.data.advisory} />
        </details>
      )}
      {e && <p className="hint">Written by Claude from the public advisory. It can be wrong; the advisory decides.</p>}
    </>
  );
}

function Facts({ finding: f }: { finding: Finding }) {
  return (
    <span className="hint vuln-facts">
      {f.details.url ? (
        <a href={f.details.url} target="_blank" rel="noreferrer">
          {f.ruleId}
        </a>
      ) : (
        f.ruleId
      )}
      {f.knownExploited && <span className="kev-text">exploited in the wild</span>}
      {f.epss !== null && <span title="FIRST’s estimate (EPSS) for the next 30 days">{f.epss < 0.001 ? 'under 0.1%' : `${(f.epss * 100).toFixed(f.epss < 0.1 ? 1 : 0)}%`} chance of an attack</span>}
      <span>{f.details.fixedVersion ? `fixed in ${f.details.fixedVersion}` : 'no fix yet'}</span>
    </span>
  );
}

function NoExplanation({ why, error, title, onRetry }: { why: 'key' | 'advisory' | 'failed'; error?: string; title: string; onRetry: () => void }) {
  return (
    <>
      <p>{inline(title)}</p>
      <p className="hint">
        {why === 'key' ? (
          <>
            There is no short, plain summary because spar has no Claude key to write it with. <a href="#/settings">Add one in Settings</a>
          </>
        ) : why === 'advisory' ? (
          'No advisory text was found to summarize.'
        ) : (
          <>
            The summary could not be written: {error}{' '}
            <button className="link" onClick={onRetry}>
              Try again
            </button>
          </>
        )}
      </p>
    </>
  );
}

/** Your files, then the package, or the packages that bring it in. */
function WhereUsed({ issue }: { issue: Issue }) {
  const { package: name, installedVersion } = issue.findings[0].details;
  const usage = useQuery({
    queryKey: ['assets', issue.asset.id, 'usage', name, installedVersion, issue.file],
    queryFn: () => api.usage(issue.asset.id, String(name), String(installedVersion ?? ''), issue.file ?? ''),
    enabled: issue.asset.type === 'repository',
  });
  const u = usage.data;
  if (!u || (!u.direct && u.via.length === 0 && !u.usedIn[String(name)])) return null;
  const own = [{ name: String(name), version: String(installedVersion ?? '') }];
  // It can be asked for directly, or imported although only another package asks for it.
  const paths = u.direct || u.usedIn[String(name)]?.total ? [own, ...u.via] : u.via;
  return (
    <section>
      <h3>Where you use it</h3>
      {u.dev && <p>Only in development: to build or test.</p>}
      <ul className="paths">
        {paths.map((path, i) => (
          <li key={i} className="path">
            <Places use={u.usedIn[path[0].name]} source={u.source} name={path[0].name} />
            {path.map((p, j) => (
              <span key={j} className="hop">
                <span className="arrow" aria-label="uses">
                  →
                </span>
                <span className={j === path.length - 1 ? 'node vulnerable' : 'node'}>
                  {p.name} <span className="hint">{p.version}</span>
                </span>
              </span>
            ))}
          </li>
        ))}
      </ul>
    </section>
  );
}

function Places({ use, source, name }: { use: Usage['usedIn'][string] | undefined; source: string | null; name: string }) {
  if (!use) return <span className="node">Your project</span>;
  if (use.total === 0) return <span className="node hint" title={`No import of ${name} was found. It can still run through a script or a config file.`}>Not imported in your code</span>;
  const shown = use.places.slice(0, 4);
  return (
    <span className="node places">
      {shown.map((p) => (
        <span key={`${p.file}:${p.line}`} className="mono">
          {source ? (
            <a href={`${source}/${p.file.split('/').map(encodeURIComponent).join('/')}#L${p.line}`} target="_blank" rel="noreferrer">
              {p.file}:{p.line}
            </a>
          ) : (
            `${p.file}:${p.line}`
          )}
        </span>
      ))}
      {use.total > shown.length && <span className="hint">and {use.total - shown.length} more</span>}
    </span>
  );
}

/** An advisory's markdown, as far as advisories use it: headings, code blocks, lists, links as text. Never HTML. */
function Markdown({ text }: { text: string }) {
  return (
    <>
      {text
        .replace(/\r/g, '')
        .split(/^```[^\n]*\n([\s\S]*?)^```\s*$/m)
        .map((part, i) =>
          i % 2 ? (
            <pre key={i}>{part}</pre>
          ) : (
            part.split(/^#{1,6}\s+(.+)$/m).map((piece, j) => (j % 2 ? <h4 key={`${i}.${j}`}>{inline(piece)}</h4> : piece.trim() && <Prose key={`${i}.${j}`} text={piece.replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '$1 ($2)')} />))
          ),
        )}
    </>
  );
}
