import { useQueryClient } from '@tanstack/react-query';
import { OpenSourcePage } from './open-source';
import { PentestPage, PentestsPage } from './pentest';
import { type FormEvent, type ReactNode, useEffect, useState } from 'react';
import { AddDialog } from './add';
import { api } from './api';
import { AssetPage } from './asset';
import { AssetsPage, HomePage, IssuesPage, ProjectPage } from './pages';
import { Menu, ProjectIcon, total } from './primitives';
import { useAction, useProjects } from './queries';
import { Settings } from './Settings';
import { currentTheme, setTheme, type Theme } from './theme';

/** The URL hash, kept in step with navigation. */
export function useHash() {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const onChange = () => {
      setHash(location.hash);
      window.scrollTo({ top: 0 });
    };
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);
  return hash;
}

/**
 * Screens by URL hash: the overview (#/), a project's (#/projects/:id, or unassigned), every asset
 * (#/assets), every issue (#/issues, or /urgent and /new, and a fix to open), one asset and its tab (#/assets/:id/setup), settings.
 */
export function Routes() {
  const hash = useHash();
  const project = /^#\/projects\/(\d+|unassigned)$/.exec(hash)?.[1];
  const asset = /^#\/assets\/(\d+)(?:\/(issues|packages|details|setup))?$/.exec(hash);
  if (project) return <ProjectPage key={project} project={project === 'unassigned' ? 'unassigned' : Number(project)} />;
  if (asset) return <AssetPage key={asset[1]} assetId={Number(asset[1])} tab={(asset[2] as 'issues' | 'packages' | 'details' | 'setup' | undefined) ?? null} />;
  if (hash === '#/assets') return <AssetsPage />;
  const pentest = /^#\/pentests(?:\/(\d+))?$/.exec(hash);
  if (pentest) return pentest[1] ? <PentestPage key={pentest[1]} id={Number(pentest[1])} /> : <PentestsPage />;
  const issues = /^#\/issues(?:\/(urgent|new|auto|fixed)(?:\/(.+))?)?$/.exec(hash);
  if (issues) return <IssuesPage key={hash} focus={issues[1] === 'urgent' || issues[1] === 'new' ? issues[1] : null} view={issues[1] === 'auto' || issues[1] === 'fixed' ? issues[1] : 'open'} openFix={issues[2] ? decodeURIComponent(issues[2]) : null} />;
  if (hash === '#/settings') return <Settings />;
  if (hash === '#/open-source') return <OpenSourcePage />;
  return <HomePage />;
}

export function Logo({ size = 22 }: { size?: number }) {
  // Two strokes meeting at an angle: a parry. Drawn, so it stays crisp at every size.
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true" className="logo-mark">
      <path d="M4 19 L14 5" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" />
      <path d="M10 19 L20 5" stroke="var(--mark)" strokeWidth="2.4" strokeLinecap="round" />
    </svg>
  );
}

const THEMES: Array<[Theme, string]> = [
  ['system', 'Match system theme'],
  ['light', 'Light theme'],
  ['dark', 'Dark theme'],
];

/** The frame around every screen: one sidebar to move around, and one Add button for every kind of asset. */
export function Shell({ children, user }: { children: ReactNode; user: string }) {
  const hash = useHash();
  const projects = useProjects();
  const [adding, setAdding] = useState(false);
  const [theme, setThemeState] = useState(currentTheme);
  const client = useQueryClient();
  const logout = useAction(async () => {
    await api.logout();
    client.clear(); // nothing from this session should show to whoever logs in next
  }, 'session');
  const page = projects.data;
  const currentProject = Number(/^#\/projects\/(\d+)$/.exec(hash)?.[1]) || undefined;
  const link = (href: string, label: ReactNode, count?: number, active = hash === href || (href === '#/' && hash === ''), exploited = false, icon: ReactNode = null) => (
    <a key={href} href={href} className={active ? 'nav-item on' : 'nav-item'}>
      {icon}
      <span className="nav-label">{label}</span>
      {exploited && <span className="nav-exploited" role="img" aria-label="has issues exploited in the wild" title="Has issues exploited in the wild" />}
      {count ? <span className="nav-count">{count}</span> : null}
    </a>
  );
  return (
    <div className="app">
      <aside className="sidebar">
        <a href="#/" className="brand">
          <Logo />
          <span className="wordmark">spar</span>
        </a>
        <button className="primary add-button" onClick={() => setAdding(true)}>
          + Add
        </button>
        <nav className="nav">
          {link('#/', 'Overview', undefined, undefined, false, <NavIcon d="M4 11l8-7 8 7v9h-5v-6H9v6H4z" />)}
          {link('#/issues', 'Issues', page ? total(page.total) : undefined, hash.startsWith('#/issues'), false, <NavIcon d="M12 4l9 16H3z M12 10v4.5 M12 17.2v.1" />)}
          {link('#/assets', 'Assets', undefined, hash === '#/assets' || hash.startsWith('#/assets/'), false, <NavIcon d="M12 3l9 4.5-9 4.5-9-4.5z M3 12l9 4.5 9-4.5 M3 16.5L12 21l9-4.5" />)}
          {link('#/pentests', 'Pentest', undefined, hash.startsWith('#/pentests'), false, <NavIcon d="M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18z M12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8z M12 1v4 M12 19v4 M1 12h4 M19 12h4" />)}
        </nav>
        <nav className="nav">
          <p className="nav-heading">
            Projects <NewProject />
          </p>
          {page?.projects.map((p) => link(`#/projects/${p.id}`, p.name, total(p.openIssues), undefined, p.exploited, <ProjectIcon project={p} />))}
          {page && page.unassigned.assets.length > 0 && link('#/projects/unassigned', <span className="muted">Not in a project</span>, total(page.unassigned.openIssues), undefined, page.unassigned.exploited)}
          {page && page.projects.length === 0 && <p className="nav-empty">Projects group assets by product or team.</p>}
        </nav>
        <div className="sidebar-foot">
          {link('#/settings', 'Settings')}
          <div className="user">
            <span className="user-email" title={user}>
              {user}
            </span>
            <Menu
              items={[
                ...THEMES.map(([id, label]) => ({
                  label: `${theme === id ? '✓ ' : ''}${label}`,
                  onSelect: () => {
                    setTheme(id);
                    setThemeState(id);
                  },
                })),
                { label: 'Log out', onSelect: () => logout.mutate() },
              ]}
            />
          </div>
        </div>
      </aside>
      <main className="main">{children}</main>
      {adding && <AddDialog projectId={currentProject} onClose={() => setAdding(false)} />}
    </div>
  );
}

const NavIcon = ({ d }: { d: string }) => (
  <svg className="nav-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={d} />
  </svg>
);

function NewProject() {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState('');
  const create = useAction(() => api.createProject(name));
  if (!open) {
    return (
      <button className="ghost small nav-add" aria-label="New project" title="New project" onClick={() => setOpen(true)}>
        +
      </button>
    );
  }
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate(undefined, {
      onSuccess: (p) => {
        setOpen(false);
        setName('');
        location.hash = `#/projects/${p.id}`;
      },
    });
  };
  return (
    <form className="nav-new" onSubmit={submit}>
      <input autoFocus placeholder="Project name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} onKeyDown={(e) => e.key === 'Escape' && setOpen(false)} onBlur={() => !name && setOpen(false)} />
      {create.error && <span className="notice bad">{create.error.message}</span>}
    </form>
  );
}
