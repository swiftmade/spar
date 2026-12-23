import { createPortal } from 'react-dom';
import { type ReactNode, useEffect, useRef, useState } from 'react';
import type { AssetType, ProjectsPage, Severity, SeverityCounts } from './api';
import type { Health } from './health';
import { useProjects } from './queries';

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const ASSET_LABEL: Record<AssetType, string> = {
  repository: 'Repository',
  domain: 'Domain',
  host: 'Server',
  image: 'Image',
  cloud_account: 'Cloud account',
};

const iconUrls = new WeakMap<ProjectsPage, Map<number, string>>();

/** Every domain's favicon address, by asset id, in the order the domains were added. */
function faviconsOf(page: ProjectsPage): Map<number, string> {
  let urls = iconUrls.get(page);
  if (!urls) {
    const assets = [...page.unassigned.assets, ...page.projects.flatMap((p) => p.assets)].filter((a) => a.icon).sort((a, b) => a.id - b.id);
    iconUrls.set(page, (urls = new Map(assets.map((a) => [a.id, `/api/domains/${a.id}/icon?v=${a.icon}`]))));
  }
  return urls;
}

/** A project's icon: the favicon of its first domain that has one, else its initial. */
export function ProjectIcon({ project }: { project: ProjectsPage['projects'][number] }) {
  const { data } = useProjects();
  const domains = new Set(project.assets.map((a) => a.id));
  const url = data && [...faviconsOf(data)].find(([id]) => domains.has(id))?.[1];
  const initial = <span className="initial" aria-hidden="true">{[...project.name][0]?.toUpperCase()}</span>;
  return url ? <Favicon key={url} url={url} size={16} fallback={initial} /> : initial;
}

function Favicon({ url, size, fallback }: { url: string; size: number; fallback: ReactNode }) {
  const [broken, setBroken] = useState(false);
  return broken ? fallback : <img className="favicon" src={url} width={size} height={size} alt="" onError={() => setBroken(true)} />;
}

/** What kind of asset it is; for a domain whose asset id is given, its favicon if it has one. */
export function AssetIcon({ type, id, size = 16 }: { type: AssetType; id?: number; size?: number }) {
  const { data } = useProjects();
  const url = type === 'domain' && id !== undefined && data ? faviconsOf(data).get(id) : undefined;
  const plain = <TypeIcon type={type} size={size} />;
  return url ? <Favicon key={url} url={url} size={size} fallback={plain} /> : plain;
}

function TypeIcon({ type, size }: { type: AssetType; size: number }) {
  const paths: Record<Exclude<AssetType, 'repository'>, string> = {
    domain: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18 M3 12h18 M12 3c3 3 3 15 0 18 M12 3c-3 3-3 15 0 18',
    host: 'M4 5h16v5H4z M4 14h16v5H4z M7 7.5h1 M7 16.5h1',
    image: 'M12 3l8 4.5v9L12 21l-8-4.5v-9z M12 12l8-4.5 M12 12v9 M12 12L4 7.5',
    cloud_account: 'M7 18a4 4 0 0 1-.5-8A6 6 0 0 1 18 9a4.5 4.5 0 0 1-.5 9z',
  };
  // Repositories all come from GitHub, so they carry its mark.
  if (type === 'repository') {
    return (
      <svg className="asset-icon" width={size} height={size} viewBox="0 0 16 16" fill="currentColor" aria-label={ASSET_LABEL[type]}>
        <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
      </svg>
    );
  }
  return (
    <svg className="asset-icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-label={ASSET_LABEL[type]}>
      <path d={paths[type]} />
    </svg>
  );
}

export const Sev = ({ severity }: { severity: Severity }) => <span className={`sev sev-${severity}`}>{severity}</span>;

/** Open issues by severity, as a compact line of counts. Nothing open says so. */
export function Counts({ counts, empty = 'Nothing open' }: { counts: SeverityCounts; empty?: string }) {
  const present = SEVERITIES.filter((s) => counts[s]);
  if (present.length === 0) return <span className="counts none">{empty}</span>;
  return (
    <span className="counts">
      {present.map((s) => (
        <span key={s} className={`count sev-text-${s}`}>
          <b>{counts[s]}</b> {s}
        </span>
      ))}
    </span>
  );
}

export const total = (c: SeverityCounts) => Object.values(c).reduce((a, b) => a + (b ?? 0), 0);

/** The one way an asset's state is shown. */
export function Status({ health, compact = false }: { health: Health; compact?: boolean }) {
  return (
    <span className={`status status-${health.state}`} title={health.detail ?? undefined}>
      <span className="dot" />
      <span className="status-label">{health.label}</span>
      {!compact && health.detail && <span className="status-detail">{health.detail}</span>}
    </span>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: Array<{ id: T; label: ReactNode; attention?: boolean }>; value: T; onChange: (t: T) => void }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={t.id === value} className={t.id === value ? 'tab on' : 'tab'} onClick={() => onChange(t.id)}>
          {t.label}
          {t.attention && <span className="attention" aria-label="needs attention" />}
        </button>
      ))}
    </div>
  );
}

export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, [onClose]);
  // On the body: inside a sticky or moving parent it would not cover the page.
  return createPortal(
    <div className="scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="dialog" role="dialog" aria-modal="true" aria-label={title}>
        <header className="dialog-head">
          <h2>{title}</h2>
          <button className="icon-button" aria-label="Close" onClick={onClose}>
            ×
          </button>
        </header>
        {children}
      </div>
    </div>,
    document.body,
  );
}

/** A small menu behind "⋯", for the actions a page needs rarely (rename, remove). */
export function Menu({ items }: { items: Array<{ label: string; onSelect: () => void; danger?: boolean; disabled?: boolean }> }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    window.addEventListener('mousedown', close);
    return () => window.removeEventListener('mousedown', close);
  }, [open]);
  return (
    <div className="menu" ref={ref}>
      <button className="icon-button" aria-label="More actions" aria-expanded={open} onClick={() => setOpen(!open)}>
        ⋯
      </button>
      {open && (
        <div className="menu-items" role="menu">
          {items.map((i) => (
            <button
              key={i.label}
              role="menuitem"
              className={i.danger ? 'danger' : undefined}
              disabled={i.disabled}
              onClick={() => {
                setOpen(false);
                i.onSelect();
              }}
            >
              {i.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * Copies text. The clipboard API exists only on https and localhost, and spar is often opened over plain http
 * inside a network, so there it falls back to selecting the text and copying that.
 */
async function copyText(text: string) {
  if (navigator.clipboard) return navigator.clipboard.writeText(text);
  const area = document.createElement('textarea');
  area.value = text;
  area.style.position = 'fixed';
  document.body.append(area);
  area.select();
  const copied = document.execCommand('copy');
  area.remove();
  if (!copied) throw new Error('Copying is blocked by the browser.');
}

/** A button that copies, and says that it did. The text is made on click: it can be long. */
export function CopyButton({ text, label = 'Copy', className = 'ghost small', title }: { text: () => string; label?: string; className?: string; title?: string }) {
  const [state, setState] = useState<'copied' | 'failed' | null>(null);
  return (
    <button
      type="button"
      className={className}
      title={title}
      onClick={() => {
        void copyText(text())
          .then(() => setState('copied'), () => setState('failed'))
          .then(() => setTimeout(() => setState(null), 1500));
      }}
    >
      {state === 'copied' ? 'Copied' : state === 'failed' ? 'Could not copy' : label}
    </button>
  );
}

export function Copy({ value, display }: { value: string; display?: string }) {
  return (
    <span className="copy">
      <code>{display ?? value}</code>
      <CopyButton text={() => value} />
    </span>
  );
}

/** A section of a page: a heading, an optional line under it, and rows or content. */
export function Section({ title, hint, action, children }: { title: string; hint?: ReactNode; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="section">
      <header className="section-head">
        <div>
          <h3>{title}</h3>
          {hint && <p className="hint">{hint}</p>}
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}

/** A label and its value, in a definition list. */
export const Fact = ({ label, children }: { label: string; children: ReactNode }) => (
  <>
    <dt>{label}</dt>
    <dd>{children}</dd>
  </>
);

/**
 * The little Markdown the domain scanner's copy uses: paragraphs (hard-wrapped lines joined), list lines,
 * `code` and **bold**. Rendered as React elements, never as HTML.
 */
export function Prose({ text }: { text: string }) {
  return (
    <div className="prose">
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

export function inline(text: string): ReactNode[] {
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
