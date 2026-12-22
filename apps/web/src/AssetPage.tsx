import { useQueryClient } from '@tanstack/react-query';
import { type CSSProperties, useEffect, useState } from 'react';
import { api, type AssetPage as Page, type FindingStatus, type SeverityCounts } from './api';
import { DomainState, VerifyDomain } from './Domains';
import { HostFactsPanel, HostState, InstallAgent, RebootWindow } from './Hosts';
import { useAction, useAsset, useProjects } from './queries';
import { ago, AssetIcon, ASSET_LABEL, IssueList, SeverityMeter } from './ui';

/** One asset: what it is, which projects it is in, its latest scan, and every issue found on it. */
export function AssetPage({ assetId }: { assetId: number }) {
  const [status, setStatus] = useState<FindingStatus>('open');
  const query = useAsset(assetId, status);
  const client = useQueryClient();

  // After Scan now, watch the light project summary for a newer scan of this asset, then refresh this page.
  const [scanFrom, setScanFrom] = useState<number | null>(null);
  const summary = useProjects(scanFrom !== null ? 10_000 : false);
  useEffect(() => {
    if (scanFrom === null || !summary.data) return;
    const asset = [...summary.data.projects.flatMap((p) => p.assets), ...summary.data.unassigned.assets].find((a) => a.id === assetId);
    if (asset?.lastScanAt && new Date(asset.lastScanAt).getTime() > scanFrom) {
      setScanFrom(null);
      void client.invalidateQueries({ queryKey: ['assets', assetId] });
    }
  }, [summary.data, scanFrom, assetId, client]);
  const scan = useAction(() => api.scanAsset(assetId));

  if (query.error) return <p className="notice bad">{query.error.message}</p>;
  const page = query.data;
  if (!page) return <div className="skeleton" />;
  const { asset, repository, domain, host, lastRun } = page;
  const waiting = !!domain?.record || (!!host && !host.lastReportAt);
  const canScan = repository?.active || domain?.verified;
  const lastScanAt = lastRun?.completedAt ?? domain?.lastCheckedAt ?? null;
  const counts: SeverityCounts = {};
  if (status === 'open') for (const i of page.issues) counts[i.severity] = (counts[i.severity] ?? 0) + 1;
  const exploited = page.issues.filter((i) => i.knownExploited).length;
  const [owner, name] = asset.type === 'repository' ? asset.name.split('/') : [ASSET_LABEL[asset.type], asset.name];

  return (
    <>
      <a href="#/" className="back rise">
        ← Projects
      </a>
      <header className="repo-header rise">
        <div>
          <p className="eyebrow asset-eyebrow">
            <AssetIcon type={asset.type} /> {owner}
          </p>
          <h1 className="repo-title">{name}</h1>
          <Memberships page={page} />
          {domain && <DomainState domain={domain} />}
          {host && <HostState host={host} />}
          {repository && (
            <p className="muted small">
              {lastRun ? (
                <>
                  Last scan of <code>{repository.defaultBranch}</code> {ago(lastRun.completedAt)} · <a href={lastRun.htmlUrl}>run on GitHub ↗</a>
                  {lastRun.status !== 'ingested' && ` · ${lastRun.note ?? lastRun.status}`}
                </>
              ) : repository.active ? (
                'Not scanned yet. Scans run on every push to the default branch, weekly overnight, and when you click Scan now.'
              ) : (
                <>
                  Merge spar's setup PR to start scanning. {repository.setupPrUrl && <a href={repository.setupPrUrl}>Review it ↗</a>}
                </>
              )}
            </p>
          )}
        </div>
        {canScan && (
          <button
            className="primary"
            disabled={scan.isPending || scanFrom !== null}
            onClick={() => scan.mutate(undefined, { onSuccess: () => setScanFrom(lastScanAt ? new Date(lastScanAt).getTime() : 0) })}
          >
            {scanFrom !== null ? (
              <>
                <span className="spinner" /> {domain ? 'Checking…' : 'Scanning…'}
              </>
            ) : scan.isPending ? (
              'Starting…'
            ) : domain ? (
              'Check now'
            ) : (
              'Scan now'
            )}
          </button>
        )}
      </header>

      {domain?.record && <VerifyDomain assetId={asset.id} domain={domain} />}
      {host && !host.lastReportAt && <InstallAgent assetId={asset.id} />}

      {status === 'open' && !waiting && (
        <section className="repo-stats rise" style={{ '--i': 1 } as CSSProperties}>
          <div className="stat">
            <span className="stat-n">{page.issues.length}</span>
            <span className="stat-label">open</span>
          </div>
          <div className={`stat ${exploited ? 'hot' : ''}`}>
            <span className="stat-n">{exploited}</span>
            <span className="stat-label">exploited in the wild</span>
          </div>
          <div className="stat wide">
            <SeverityMeter counts={counts} />
          </div>
        </section>
      )}

      {lastRun?.status === 'ingested' && lastRun.note && <p className="notice warn">{lastRun.note}</p>}
      {scan.error && <p className="notice bad">{scan.error.message}</p>}
      {page.intelError && <p className="notice">Exploitability data (CISA KEV, EPSS) could not be updated: {page.intelError}. Issues are ranked by severity.</p>}

      {page.pullRequests.length > 0 && (
        <section className="prs rise" style={{ '--i': 2 } as CSSProperties}>
          <h2 className="title small-title">Pull request reviews</h2>
          <ul>
            {page.pullRequests.map((pr) => (
              <li key={pr.number}>
                <a href={pr.url}>#{pr.number} ↗</a>
                {pr.newCount > 0 ? (
                  <span className="pill bad">
                    <span className="dot" />
                    {pr.newCount} new
                  </span>
                ) : (
                  <span className="pill good">
                    <span className="dot" />
                    clean
                  </span>
                )}
                {pr.fixedCount > 0 && <span className="pill good">fixes {pr.fixedCount}</span>}
                <span className="muted small">{ago(pr.updatedAt)}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {host?.facts && <HostFactsPanel facts={host.facts} />}
      {host?.lastReportAt && <RebootWindow assetId={asset.id} host={host} />}

      {!waiting && (
        <IssueList issues={page.issues} status={status} onStatus={setStatus} emptyOpen={lastScanAt ? 'Nothing open. Nicely done.' : 'No issues yet.'} />
      )}
    </>
  );
}

/** The projects this asset is in, with add and remove. */
function Memberships({ page }: { page: Page }) {
  const projects = useProjects();
  const add = useAction((projectId: number) => api.addToProject(projectId, page.asset.id));
  const remove = useAction((projectId: number) => api.removeFromProject(projectId, page.asset.id));
  const memberOf = new Set(page.asset.projects.map((p) => p.id));
  const others = (projects.data?.projects ?? []).filter((p) => !memberOf.has(p.id));
  const error = add.error ?? remove.error;

  return (
    <div className="memberships">
      {page.asset.projects.length === 0 && <span className="muted small">Not in a project yet</span>}
      {page.asset.projects.map((p) => (
        <span key={p.id} className="chip">
          <a href={`#/projects/${p.id}`}>{p.name}</a>
          <button className="chip-x" aria-label={`Remove from ${p.name}`} disabled={remove.isPending} onClick={() => remove.mutate(p.id)}>
            ×
          </button>
        </span>
      ))}
      {others.length > 0 && (
        <select className="add-to" value="" disabled={add.isPending} onChange={(e) => add.mutate(Number(e.target.value))}>
          <option value="" disabled>
            + Add to project
          </option>
          {others.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      )}
      {error && <span className="notice bad small">{error.message}</span>}
    </div>
  );
}
