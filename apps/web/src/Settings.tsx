import { useQueryClient } from '@tanstack/react-query';
import { type CSSProperties, type FormEvent, useState } from 'react';
import { api, type GitHubStatus, type Repo } from './api';
import { keys, refreshSoon, useAction, useGitHub, useSettings } from './queries';
import { AssetIcon } from './ui';

/** Connections and keys: the GitHub App and each repository's setup, and the Claude API key. */
export function Settings() {
  // Setup PRs change on GitHub, not here: while one is in progress, keep looking.
  const github = useGitHub((q) =>
    q.state.data?.installations.some((i) => i.repositories.some((r) => r.setupStatus === 'pending' || r.setupStatus === 'pr_open')) ? 10_000 : false,
  );
  return (
    <>
      <header className="repo-header rise">
        <div>
          <p className="eyebrow">Settings</p>
          <h1 className="display">Connections</h1>
        </div>
      </header>
      {github.error && <p className="notice bad">{github.error.message}</p>}
      {!github.data ? <div className="skeleton" /> : github.data.app ? <GitHub github={github.data} /> : <NoGitHub />}
      <Alerts />
      <ClaudeKey />
    </>
  );
}

function NoGitHub() {
  return (
    <section className="panel rise">
      <p className="eyebrow">GitHub</p>
      <h3 className="card-title">Not connected</h3>
      <p className="muted small">
        Connect GitHub from the <a href="#/">dashboard</a>: spar creates a private GitHub App for this server.
      </p>
    </section>
  );
}

function GitHub({ github }: { github: GitHubStatus }) {
  const client = useQueryClient();
  const sync = useAction(api.sync, 'github');
  const disconnect = useAction(api.disconnect, 'github');
  const app = github.app!;
  const error = sync.error ?? disconnect.error;
  return (
    <section className="section rise">
      <div className="panel">
        <div className="section-head">
          <div>
            <p className="eyebrow">GitHub App</p>
            <h3 className="card-title">
              <a href={app.htmlUrl}>{app.name} ↗</a>
            </h3>
          </div>
          <span className="title-actions">
            <button className="ghost small" disabled={sync.isPending} onClick={() => sync.mutate(undefined, { onSuccess: () => refreshSoon(client, keys.github) })}>
              {sync.isPending ? 'Syncing…' : '↻ Sync with GitHub'}
            </button>
            <button
              className="ghost danger small"
              disabled={disconnect.isPending}
              onClick={() => {
                if (confirm('Disconnect GitHub? spar forgets this App and its repositories. The App stays on GitHub until you delete it there.')) {
                  disconnect.mutate();
                }
              }}
            >
              Disconnect
            </button>
          </span>
        </div>
        <p className="muted small">
          {github.webhooks
            ? 'GitHub notifies spar of changes as they happen; spar double-checks hourly.'
            : 'spar is not reachable from the internet, so it checks GitHub every few minutes. Checks that find nothing new do not count against the rate limit.'}
        </p>
        {!app.credentialsReadable && (
          <p className="notice bad">
            spar cannot read the stored GitHub App key. Was <code>SPAR_SECRET_KEY</code> changed? Restore the previous value, or disconnect and
            connect GitHub again.
          </p>
        )}
        {error && <p className="notice bad">{error.message}</p>}
      </div>

      {github.installations.length === 0 && (
        <div className="panel empty">
          <p>
            The App exists but is not installed yet. <a href={app.installUrl}>Install it and choose repositories →</a>
          </p>
        </div>
      )}
      {github.installations.map((inst) => (
        <div key={inst.id} className="installation">
          <div className="installation-head">
            <span className="account">
              <span className="avatar small" aria-hidden="true">
                {inst.account[0]?.toUpperCase()}
              </span>
              {inst.account}
            </span>
            <a href={inst.settingsUrl} className="small">
              Choose repositories ↗
            </a>
          </div>
          {inst.suspended && <p className="notice bad">This installation is suspended on GitHub.</p>}
          {inst.repositories.length === 0 && !inst.suspended && <p className="muted">No repositories selected.</p>}
          <ul className="asset-list">
            {inst.repositories.map((r, i) => (
              <RepoSetup key={r.id} repo={r} index={i} />
            ))}
          </ul>
        </div>
      ))}
    </section>
  );
}

const STATUS: Record<Repo['setupStatus'], { label: string; tone: string }> = {
  pending: { label: 'Opening setup PR', tone: 'neutral' },
  pr_open: { label: 'Setup PR waiting', tone: 'warn' },
  installed: { label: 'Protected', tone: 'good' },
  pr_closed: { label: 'Setup PR closed', tone: 'neutral' },
};

/** A repository's setup with spar: its workflow PR, and what to do when it is stuck. */
function RepoSetup({ repo, index }: { repo: Repo; index: number }) {
  const client = useQueryClient();
  const retry = useAction(() => api.retrySetup(repo.id), 'github');
  const failed = repo.setupStatus === 'pending' && !!repo.setupError;
  const updating = repo.active && repo.setupStatus === 'pr_open';
  // spar retries on every sync, and most causes (an empty or archived repository) are waiting on someone, not broken.
  const status = failed
    ? { label: 'Needs attention', tone: 'warn' }
    : updating
      ? { label: 'Update waiting', tone: 'warn' }
      : repo.active
        ? STATUS.installed
        : STATUS[repo.setupStatus];
  return (
    <li className="asset-row setup-row rise" style={{ '--i': index } as CSSProperties}>
      <a className="asset-name" href={`#/assets/${repo.assetId}`}>
        <AssetIcon type="repository" />
        {repo.fullName}
      </a>
      <span className={failed ? 'small warn-text' : 'muted small'}>
        {failed
          ? repo.setupError
          : updating
            ? 'spar proposes an updated workflow; scans continue meanwhile.'
            : repo.setupStatus === 'pr_open'
              ? 'Merge the setup PR to start scanning.'
              : repo.setupStatus === 'pr_closed'
                ? 'The setup PR was closed, so spar leaves this repository alone.'
                : repo.active
                  ? ''
                  : 'spar is opening a PR with its workflow.'}
      </span>
      <span className={`pill ${status.tone}`}>
        <span className="dot" />
        {status.label}
      </span>
      <span className="title-actions">
        {repo.setupPrUrl && repo.setupStatus === 'pr_open' && (
          <a className="button ghost small" href={repo.setupPrUrl}>
            Review PR ↗
          </a>
        )}
        {(failed || repo.setupStatus === 'pr_closed') && (
          <button className="ghost small" disabled={retry.isPending} onClick={() => retry.mutate(undefined, { onSuccess: () => refreshSoon(client, keys.github) })}>
            {repo.setupStatus === 'pr_closed' ? 'Open again' : 'Retry now'}
          </button>
        )}
      </span>
      {retry.error && <p className="notice bad small">{retry.error.message}</p>}
    </li>
  );
}

/**
 * Where spar posts news: only new critical issues, and issues CISA lists as exploited in the wild. Asset
 * baselines and issues that were there before never post.
 */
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
    <section className="panel rise">
      <p className="eyebrow">Alerts</p>
      <h3 className="card-title">{status?.configured ? `Posting to ${status.host}` : 'Not set up'}</h3>
      <p className="muted small">
        spar posts when something new needs attention: a new critical issue, or a vulnerability CISA lists as exploited in the wild. Not
        what a first scan finds, not what was already there, not ignored issues, and each at most once. One message per scan, and one
        for the daily check against new advisories.
      </p>
      {status?.configured ? (
        <div className="key-row">
          <button className="ghost small" disabled={test.isPending} onClick={() => test.mutate()}>
            {test.isSuccess ? 'Sent' : 'Send a test'}
          </button>
          <button className="ghost small" disabled={remove.isPending} onClick={() => remove.mutate()}>
            Remove
          </button>
        </div>
      ) : (
        <form className="inline" onSubmit={submit}>
          <input type="url" placeholder="https://hooks.slack.com/services/…" required value={url} onChange={(e) => setUrl(e.target.value)} />
          <button className="primary" disabled={save.isPending}>
            {save.isPending ? 'Testing…' : 'Save'}
          </button>
        </form>
      )}
      <p className="muted small">A Slack incoming webhook; Mattermost and Rocket.Chat accept the same. spar sends a test message before saving it.</p>
      {status?.lastError && <p className="notice warn small">The last alert could not be sent: {status.lastError}. spar retries for a day.</p>}
      {error && <p className="notice bad">{error.message}</p>}
    </section>
  );
}

function ClaudeKey() {
  const settings = useSettings();
  const saved = settings.data?.claudeKey;
  const [key, setKey] = useState('');
  const save = useAction(() => api.setClaudeKey(key), 'settings');
  const remove = useAction(api.removeClaudeKey, 'settings');
  const error = settings.error ?? save.error ?? remove.error;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(undefined, { onSuccess: () => setKey('') });
  };
  return (
    <section className="panel rise">
      <p className="eyebrow">Claude API key</p>
      <h3 className="card-title">{saved?.configured ? 'Ready for fixes' : 'Not set yet'}</h3>
      <p className="muted small">Used to write fixes for issues. Stored encrypted on this server, and only ever shown as its last four characters.</p>
      {saved?.configured ? (
        <div className="key-row">
          <code className="key">sk-ant-••••{saved.last4}</code>
          <button className="ghost small" disabled={remove.isPending} onClick={() => remove.mutate()}>
            Remove
          </button>
        </div>
      ) : (
        <form className="inline" onSubmit={submit}>
          <input type="password" placeholder="sk-ant-…" required value={key} onChange={(e) => setKey(e.target.value)} />
          <button className="primary" disabled={save.isPending}>
            Save
          </button>
        </form>
      )}
      {error && <p className="notice bad">{error.message}</p>}
    </section>
  );
}
