import { useQueryClient } from '@tanstack/react-query';
import { type ChangeEvent, type FormEvent, type ReactNode, useEffect, useState } from 'react';
import { api, SESSION_ENDED } from './api';
import { Logo, Routes, Shell } from './shell';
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

function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <main className="auth">
      <div className="auth-card">
        <div className="brand">
          <Logo />
          <span className="wordmark">spar</span>
        </div>
        {children}
      </div>
    </main>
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
    <form className="step" onSubmit={submitting(() => setup.mutate())}>
      <h1>Claim this spar server</h1>
      {tokenConfigured ? (
        <p className="hint">
          Enter the setup token from <code>SPAR_SETUP_TOKEN</code>, then create the admin account.
        </p>
      ) : (
        <p className="notice bad">
          <code>SPAR_SETUP_TOKEN</code> is not set on the server. Set it to a long random value and restart spar, so nobody else can claim this
          instance first.
        </p>
      )}
      <label className="field">
        Setup token
        <input type="password" required {...field('token')} />
      </label>
      <label className="field">
        Your email
        <input type="email" required autoComplete="email" {...field('email')} />
      </label>
      <label className="field">
        Password
        <input type="password" required minLength={12} autoComplete="new-password" {...field('password')} />
        <small className="hint">At least 12 characters.</small>
      </label>
      {setup.error && <p className="notice bad">{setup.error.message}</p>}
      <button className="primary" disabled={setup.isPending || !tokenConfigured}>
        {setup.isPending ? 'Creating…' : 'Create admin account'}
      </button>
    </form>
  );
}

function Login() {
  const { values, field } = useForm({ email: '', password: '' });
  const login = useAction(() => api.login(values), 'session');
  return (
    <form className="step" onSubmit={submitting(() => login.mutate())}>
      <h1>Log in</h1>
      <label className="field">
        Email
        <input type="email" required autoComplete="email" {...field('email')} />
      </label>
      <label className="field">
        Password
        <input type="password" required autoComplete="current-password" {...field('password')} />
      </label>
      {login.error && <p className="notice bad">{login.error.message}</p>}
      <button className="primary" disabled={login.isPending}>
        {login.isPending ? 'Logging in…' : 'Log in'}
      </button>
    </form>
  );
}
