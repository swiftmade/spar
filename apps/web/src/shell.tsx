import { useQueryClient } from '@tanstack/react-query';
import { OpenSourcePage } from './open-source';
import { NewProjectDialog } from './projects';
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
import { hashPath } from './url-state';

/** The URL hash without the filters in it, kept in step with navigation. */
export function useHash() {
  const [hash, setHash] = useState(hashPath);
  useEffect(() => {
    const onChange = () => {
      setHash(hashPath());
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

export function Logo({ size = 28 }: { size?: number }) {
  // An uppercut seen from the palm side: rolled fingers, tucked thumb, cuff. public/favicon.svg is a simpler, upright cut for 16px.
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" className="logo-mark">
    <g transform="translate(32 32) rotate(13) scale(.9) translate(-32 -30.500)" fill="var(--signal)" stroke="var(--signal-ink)" strokeWidth="5" strokeLinejoin="round" strokeLinecap="round">
        <path d="M20 44C11.500 42 6 35.500 6 28 6 24.500 7 22 8.500 20 5.500 14.500 8 7 15.500 4 22.500 1.200 36 .5 45 2.500 53.500 4.500 59 11 59 19 59 25 56.500 29.500 53.500 33 51 36 49 39.500 48 44Z" />
        <path d="M19.500 44H48.500V56.500a3 3 0 0 1-3 3H22.500a3 3 0 0 1-3-3Z" />
        <path fill="none" d="M8.500 20C13.500 16.500 22 17.500 23 25V37M23 30.500C31 34 41 33.500 47.500 29.500" />
      </g>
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
  return (
    <>
      <button className="ghost small nav-add" aria-label="New project" title="New project" onClick={() => setOpen(true)}>
        +
      </button>
      {open && <NewProjectDialog onClose={() => setOpen(false)} />}
    </>
  );
}
