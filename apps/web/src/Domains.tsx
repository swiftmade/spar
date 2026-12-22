import { type FormEvent, useState } from 'react';
import { api, type AssetPage } from './api';
import { useAction } from './queries';
import { ago } from './ui';

/** "+ Add a domain": opens an inline form; on success, goes to the domain's page to verify it. */
export function AddDomain({ projectId }: { projectId?: number }) {
  const [open, setOpen] = useState(false);
  const [hostname, setHostname] = useState('');
  const add = useAction(() => api.addDomain(hostname, projectId));
  if (!open) {
    return (
      <button className="ghost small" onClick={() => setOpen(true)}>
        + Add a domain
      </button>
    );
  }
  const submit = (e: FormEvent) => {
    e.preventDefault();
    add.mutate(undefined, { onSuccess: ({ id }) => (location.hash = `#/assets/${id}`) });
  };
  return (
    <form className="inline new-project" onSubmit={submit}>
      <input autoFocus placeholder="app.example.com" value={hostname} onChange={(e) => setHostname(e.target.value)} required maxLength={300} />
      <button className="primary" disabled={add.isPending}>
        Add
      </button>
      <button type="button" className="ghost" onClick={() => setOpen(false)}>
        Cancel
      </button>
      {add.error && <span className="notice bad small">{add.error.message}</span>}
    </form>
  );
}

/** A domain's state under its name: how to verify it, or when it was last checked. */
export function DomainState({ domain }: { domain: NonNullable<AssetPage['domain']> }) {
  if (!domain.record) {
    return (
      <p className="muted small">
        {domain.lastCheckedAt ? `Last checked ${ago(domain.lastCheckedAt)}` : 'First check running…'} · checked from outside, daily
        {domain.lastError && (
          <>
            {' · '}
            <span className="warn-text">{domain.lastError}</span>
          </>
        )}
      </p>
    );
  }
  return null;
}

/**
 * Verification: spar only checks a domain once a DNS record proves the team controls it, so spar never
 * probes someone else's site.
 */
export function VerifyDomain({ assetId, domain }: { assetId: number; domain: NonNullable<AssetPage['domain']> }) {
  const verify = useAction(() => api.verifyDomain(assetId));
  const remove = useAction(() => api.removeDomain(assetId));
  const record = domain.record!;
  const result = verify.data;
  return (
    <section className="panel verify rise">
      <p className="eyebrow">Verify {domain.hostname}</p>
      <h3 className="card-title">Prove this domain is yours</h3>
      <p className="muted small">
        Add this TXT record at your DNS provider and keep it: spar looks for it before every check, and checks the domain only while it is there.
      </p>
      <dl className="dns-record">
        <dt>Type</dt>
        <dd>
          <code>TXT</code>
        </dd>
        <dt>Name</dt>
        <dd>
          <Copyable value={record.name} />
        </dd>
        <dt>Value</dt>
        <dd>
          <Copyable value={record.value} />
        </dd>
      </dl>
      <div className="title-actions">
        <button className="primary" disabled={verify.isPending} onClick={() => verify.mutate()}>
          {verify.isPending ? 'Looking…' : 'Verify'}
        </button>
        <button
          className="ghost danger small"
          disabled={remove.isPending}
          onClick={() => remove.mutate(undefined, { onSuccess: () => (location.hash = '#/') })}
        >
          Remove domain
        </button>
      </div>
      {result && !result.verified && (
        <p className="notice warn small">
          {result.found.length
            ? `Found ${result.found.map((v) => `"${v}"`).join(', ')}, but not spar's value. Check for typos.`
            : 'No TXT record there yet. DNS changes can take a few minutes to show up.'}
        </p>
      )}
      {(verify.error ?? remove.error) && <p className="notice bad small">{(verify.error ?? remove.error)!.message}</p>}
    </section>
  );
}

function Copyable({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <span className="copyable">
      <code>{value}</code>
      <button
        className="ghost small"
        onClick={() =>
          void navigator.clipboard.writeText(value).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          })
        }
      >
        {copied ? 'Copied' : 'Copy'}
      </button>
    </span>
  );
}
