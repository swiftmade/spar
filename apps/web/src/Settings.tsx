import { useQueryClient } from '@tanstack/react-query';
import { type FormEvent, useState } from 'react';
import { GitHubConnect } from './add';
import { api } from './api';
import { PageHeader } from './pages';
import { Fact, Section } from './primitives';
import { keys, refreshSoon, useAction, useGitHub, useSettings } from './queries';

/** What applies to the whole spar server. What belongs to one asset is on that asset's Setup tab. */
export function Settings() {
  return (
    <div className="page narrow">
      <PageHeader title="Settings" />
      <GitHub />
      <Alerts />
      <ClaudeKey />
      <p className="hint settings-foot">
        <a href="#/open-source">Open source licenses</a>
      </p>
    </div>
  );
}

function GitHub() {
  const github = useGitHub();
  const client = useQueryClient();
  const sync = useAction(api.sync, 'github');
  const disconnect = useAction(api.disconnect, 'github');
  const data = github.data;
  const error = github.error ?? sync.error ?? disconnect.error;
  if (!data) return <Section title="GitHub">{error ? <p className="notice bad">{error.message}</p> : <div className="loading" />}</Section>;
  if (!data.app) {
    return (
      <Section title="GitHub" hint="Not connected.">
        <GitHubConnect />
      </Section>
    );
  }
  const repos = data.installations.reduce((n, i) => n + i.repositories.length, 0);
  return (
    <Section
      title="GitHub"
      hint={data.webhooks ? 'GitHub tells spar about changes as they happen.' : 'spar is not reachable from the internet, so it checks GitHub every few minutes.'}
      action={
        <span className="row-actions">
          <button className="secondary small" disabled={sync.isPending} onClick={() => sync.mutate(undefined, { onSuccess: () => refreshSoon(client, keys.github) })}>
            {sync.isPending ? 'Syncing…' : 'Sync now'}
          </button>
          <button
            className="ghost small danger"
            disabled={disconnect.isPending}
            onClick={() => confirm('Disconnect GitHub? spar forgets this App and its repositories; the App stays on GitHub until you delete it there.') && disconnect.mutate()}
          >
            Disconnect
          </button>
        </span>
      }
    >
      <dl className="facts">
        <Fact label="App">
          <a href={data.app.htmlUrl}>{data.app.name} ↗</a>
        </Fact>
        {data.installations.length === 0 ? (
          <Fact label="Installed on">
            <a href={data.app.installUrl}>Not yet: install it ↗</a>
          </Fact>
        ) : (
          data.installations.map((i) => (
            <Fact key={i.id} label={i.account}>
              {i.suspended ? 'Suspended on GitHub' : `${i.repositories.length} ${i.repositories.length === 1 ? 'repository' : 'repositories'}`} ·{' '}
              <a href={i.settingsUrl}>choose ↗</a>
            </Fact>
          ))
        )}
        {repos > 0 && (
          <Fact label="Repositories">
            <a href="#/assets">Their setup is on each repository’s page</a>
          </Fact>
        )}
      </dl>
      {!data.app.credentialsReadable && (
        <p className="notice bad">spar cannot read the stored GitHub App key. Was SPAR_SECRET_KEY changed? Restore it, or disconnect and connect again.</p>
      )}
      {error && <p className="notice bad">{error.message}</p>}
    </Section>
  );
}

/** Where spar posts news: new critical issues, and issues CISA lists as exploited, again when one comes back after a fix. Never baselines. */
function Alerts() {
  const settings = useSettings();
  const [url, setUrl] = useState('');
  const save = useAction(() => api.setAlertWebhook(url), 'settings');
  const test = useAction(api.testAlertWebhook, 'settings');
  const remove = useAction(api.removeAlertWebhook, 'settings');
  const status = settings.data?.alerts;
  const error = save.error ?? test.error ?? remove.error;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(undefined, { onSuccess: () => setUrl('') });
  };
  return (
    <Section
      title="Alerts"
      hint="A message when something new needs attention: a new critical issue, or one exploited in the wild. Not what a first scan finds, not ignored issues. An issue alerts again if it comes back after a fix, at most once a day."
      action={
        status?.configured && (
          <span className="row-actions">
            <button className="secondary small" disabled={test.isPending} onClick={() => test.mutate()}>
              {test.isSuccess ? 'Sent' : 'Send a test'}
            </button>
            <button className="ghost small" disabled={remove.isPending} onClick={() => remove.mutate()}>
              Remove
            </button>
          </span>
        )
      }
    >
      {status?.configured ? (
        <dl className="facts">
          <Fact label="Posting to">{status.host}</Fact>
          {status.lastError && (
            <Fact label="Last attempt">
              <span className="warn-text">failed: {status.lastError} (retried for a day)</span>
            </Fact>
          )}
        </dl>
      ) : (
        <form className="inline" onSubmit={submit}>
          <input type="url" placeholder="Slack incoming webhook URL" required value={url} onChange={(e) => setUrl(e.target.value)} />
          <button className="primary" disabled={save.isPending}>
            {save.isPending ? 'Testing…' : 'Save'}
          </button>
        </form>
      )}
      {error && <p className="notice bad">{error.message}</p>}
    </Section>
  );
}

function ClaudeKey() {
  const settings = useSettings();
  const [key, setKey] = useState('');
  const save = useAction(() => api.setClaudeKey(key), 'settings');
  const remove = useAction(api.removeClaudeKey, 'settings');
  const saved = settings.data?.claudeKey;
  const error = save.error ?? remove.error;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(undefined, { onSuccess: () => setKey('') });
  };
  return (
    <Section
      title="Claude"
      hint="Your Anthropic API key, for explaining vulnerabilities in plain words. Claude gets the public advisory and the package’s name, never your code. Each is written once, when someone first opens it. The key is stored encrypted."
      action={
        saved?.configured && (
          <button className="ghost small" disabled={remove.isPending} onClick={() => remove.mutate()}>
            Remove
          </button>
        )
      }
    >
      {saved?.configured ? (
        <dl className="facts">
          <Fact label="API key">
            <code>sk-ant-••••{saved.last4}</code>
          </Fact>
        </dl>
      ) : (
        <form className="inline" onSubmit={submit}>
          <input type="password" placeholder="sk-ant-…" required value={key} onChange={(e) => setKey(e.target.value)} />
          <button className="primary" disabled={save.isPending}>
            Save
          </button>
        </form>
      )}
      {error && <p className="notice bad">{error.message}</p>}
    </Section>
  );
}
