import { useQueryClient } from '@tanstack/react-query';
import { type ChangeEvent, type FormEvent, type ReactNode, useEffect, useState } from 'react';
import { AssetPage } from './AssetPage';
import { Dashboard } from './Dashboard';
import { ProjectPage } from './ProjectPage';
import { Settings } from './Settings';
import { api, SESSION_ENDED } from './api';
import { keys, useAction, useSession } from './queries';

export function App() {
  const session = useSession();
  const client = useQueryClient();
  // Any request that finds the session gone (expired, logged out elsewhere) sends us back to the login form.
  useEffect(() => {
    const ended = () => void client.invalidateQueries({ queryKey: keys.session });
    window.addEventListener(SESSION_ENDED, ended);
    return () => window.removeEventListener(SESSION_ENDED, ended);
  }, [client]);

  if (session.error) {
    return (
      <AuthLayout>
        <p className="notice bad">Cannot reach the spar server: {session.error.message}</p>
      </AuthLayout>
    );
  }
  if (!session.data) return <div className="boot" aria-busy="true" />;
  if (session.data.setupRequired) {
    return (
      <AuthLayout>
        <Setup tokenConfigured={!!session.data.setupTokenConfigured} />
      </AuthLayout>
    );
  }
  if (!session.data.user) {
    return (
      <AuthLayout>
        <Login />
      </AuthLayout>
    );
  }
  return (
    <Shell user={session.data.user.email}>
      <Routes />
    </Shell>
  );
}

/** The URL hash, kept in step with navigation. */
function useHash() {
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

/** Screens by URL hash: projects (#/), a project (#/projects/:id or unassigned), an asset (#/assets/:id), settings. */
function Routes() {
  const hash = useHash();
  const project = /^#\/projects\/(\d+|unassigned)$/.exec(hash)?.[1];
  const asset = /^#\/assets\/(\d+)$/.exec(hash)?.[1];
  if (project) return <ProjectPage key={project} project={project === 'unassigned' ? 'unassigned' : Number(project)} />;
  if (asset) return <AssetPage key={asset} assetId={Number(asset)} />;
  if (hash === '#/settings') return <Settings />;
  return <Dashboard />;
}

export function Logo({ size = 22 }: { size?: number }) {
  // Two strokes meeting at an angle: a parry. Drawn, so it stays crisp at every size.
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true" className="logo-mark">
      <path d="M4 19 L14 5" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" />
      <path d="M10 19 L20 5" stroke="var(--signal)" strokeWidth="2.4" strokeLinecap="round" />
      <path d="M3 13 H21" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" opacity="0.35" />
    </svg>
  );
}

function Shell({ children, user }: { children: ReactNode; user: string }) {
  const inSettings = useHash() === '#/settings';
  const client = useQueryClient();
  const logout = useAction(async () => {
    await api.logout();
    client.clear(); // nothing from this session should show to whoever logs in next
  }, 'session');
  return (
    <div className="shell">
      <header className="topbar">
        <span className="topbar-left">
          <a href="#/" className="brand">
            <Logo />
            <span className="wordmark">spar</span>
          </a>
          <nav className="nav">
            <a href="#/" className={inSettings ? '' : 'active'}>
              Projects
            </a>
            <a href="#/settings" className={inSettings ? 'active' : ''}>
              Settings
            </a>
          </nav>
        </span>
        <span className="topbar-user">
          <span className="avatar" aria-hidden="true">
            {user[0]?.toUpperCase()}
          </span>
          <span className="muted hide-narrow">{user}</span>
          <button className="ghost small" disabled={logout.isPending} onClick={() => logout.mutate()}>
            Log out
          </button>
        </span>
      </header>
      <main className="page">{children}</main>
    </div>
  );
}

/** First-run and login: the product's promise on one side, the form on the other. */
function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="auth">
      <aside className="auth-brand">
        <div className="brand big">
          <Logo size={34} />
          <span className="wordmark">spar</span>
        </div>
        <h1 className="display">
          Open-source scanners,
          <br />
          <em>one calm place</em> for what they find.
        </h1>
        <ul className="auth-points">
          <li>Scans run in your CI. Your code never leaves GitHub.</li>
          <li>Findings deduplicated across trivy, opengrep and gitleaks.</li>
          <li>Ranked by what attackers actually exploit.</li>
        </ul>
        <div className="scanline" aria-hidden="true" />
      </aside>
      <section className="auth-form">{children}</section>
    </div>
  );
}

/** Form state plus `field(name)`, which gives an input its value and change handler. */
function useForm<T extends Record<string, string>>(initial: T) {
  const [values, setValues] = useState(initial);
  const field = (name: keyof T) => ({
    value: values[name],
    onChange: (e: ChangeEvent<HTMLInputElement>) => setValues((v) => ({ ...v, [name]: e.target.value })),
  });
  return { values, field };
}

const submitting = (mutate: () => void) => (e: FormEvent) => {
  e.preventDefault();
  mutate();
};

function Setup({ tokenConfigured }: { tokenConfigured: boolean }) {
  const { values, field } = useForm({ token: '', email: '', password: '' });
  const setup = useAction(() => api.setup(values), 'session');
  return (
    <form className="form-card rise" onSubmit={submitting(() => setup.mutate())}>
      <p className="eyebrow">First run</p>
      <h2 className="title">Claim this spar server</h2>
      {tokenConfigured ? (
        <p className="muted">
          Enter the setup token from <code>SPAR_SETUP_TOKEN</code>, then create the admin account.
        </p>
      ) : (
        <p className="notice bad">
          <code>SPAR_SETUP_TOKEN</code> is not set on the server. Set it to a long random value and restart spar, so nobody else can claim this
          instance first.
        </p>
      )}
      <label>
        Setup token
        <input type="password" required {...field('token')} />
      </label>
      <label>
        Your email
        <input type="email" required autoComplete="email" {...field('email')} />
      </label>
      <label>
        Password
        <input type="password" required minLength={12} autoComplete="new-password" {...field('password')} />
        <small>At least 12 characters.</small>
      </label>
      {setup.error && <p className="notice bad">{setup.error.message}</p>}
      <button className="primary wide" disabled={setup.isPending || !tokenConfigured}>
        {setup.isPending ? 'Creating…' : 'Create admin account'}
      </button>
    </form>
  );
}

function Login() {
  const { values, field } = useForm({ email: '', password: '' });
  const login = useAction(() => api.login(values), 'session');
  return (
    <form className="form-card rise" onSubmit={submitting(() => login.mutate())}>
      <p className="eyebrow">Welcome back</p>
      <h2 className="title">Log in</h2>
      <label>
        Email
        <input type="email" required autoComplete="email" {...field('email')} />
      </label>
      <label>
        Password
        <input type="password" required autoComplete="current-password" {...field('password')} />
      </label>
      {login.error && <p className="notice bad">{login.error.message}</p>}
      <button className="primary wide" disabled={login.isPending}>
        {login.isPending ? 'Logging in…' : 'Log in'}
      </button>
    </form>
  );
}
