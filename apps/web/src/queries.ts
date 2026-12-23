import { keepPreviousData, QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect } from 'react';
import { api, type IssueView, type ProjectRef, type ProjectsPage } from './api';

/**
 * Server state lives in TanStack Query: one cache, one set of keys. Reads are `useQuery`; writes are
 * `useMutation` and invalidate what they change. Focus and reconnect refetching keeps pages current.
 */
export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      // A 4xx will not get better by asking again; a dropped connection might.
      retry: (count, error) => count < 2 && !/^(4\d\d|Unauthorized|Not Found)/.test((error as Error).message),
    },
  },
});

export const keys = {
  session: ['session'] as const,
  projects: ['projects'] as const,
  /** Under projects, so whatever changes findings refreshes it. */
  overview: ['projects', 'overview'] as const,
  projectIssues: (project: ProjectRef, status: IssueView) => ['projects', project, 'issues', status] as const,
  asset: (id: number, status: IssueView) => ['assets', id, status] as const,
  packages: (id: number) => ['assets', id, 'packages'] as const,
  github: ['github'] as const,
  settings: ['settings'] as const,
  pentests: ['pentests'] as const,
};

export const useSession = () => useQuery({ queryKey: keys.session, queryFn: api.session, staleTime: Infinity });

type Interval<T> = number | false | ((query: { state: { data: T | undefined } }) => number | false);

export const useProjects = (refetchInterval?: Interval<Awaited<ReturnType<typeof api.projects>>>) =>
  useQuery({ queryKey: keys.projects, queryFn: api.projects, refetchInterval });

/** An asset can be in several projects; here each is once. */
export const distinctAssets = (page: ProjectsPage) => [...new Map([...page.unassigned.assets, ...page.projects.flatMap((p) => p.assets)].map((a) => [a.id, a])).values()];

/** While another view loads, the last one's data stays (`isPlaceholderData`): its counts hold for every view, its issues do not. */
export const useProjectIssues = (project: ProjectRef, status: IssueView) =>
  useQuery({ queryKey: keys.projectIssues(project, status), queryFn: () => api.projectIssues(project, status), placeholderData: keepPreviousData });

export const useOverview = () => useQuery({ queryKey: keys.overview, queryFn: api.overview });

/** Looked at again while a scan or check runs, however it was started. */
export const useAsset = (id: number, status: IssueView) =>
  useQuery({
    queryKey: keys.asset(id, status),
    queryFn: () => api.asset(id, status),
    placeholderData: keepPreviousData,
    refetchInterval: (query) => (query.state.data?.scanning ? 5_000 : false),
  });

export const usePackages = (assetId: number) => useQuery({ queryKey: keys.packages(assetId), queryFn: () => api.packages(assetId) });

/** Looked at again while a scan runs: it takes minutes, in CI. */
export const useReleases = (assetId: number) =>
  useQuery({
    queryKey: ['assets', assetId, 'releases'],
    queryFn: () => api.releases(assetId),
    refetchInterval: (query) => (query.state.data?.some((r) => r.status === 'scanning' || r.status === 'pending') ? 20_000 : false),
  });

export const useGitHub = (refetchInterval?: Interval<Awaited<ReturnType<typeof api.github>>>) =>
  useQuery({ queryKey: keys.github, queryFn: api.github, refetchInterval });

export const useSettings = () => useQuery({ queryKey: keys.settings, queryFn: api.settings });

/**
 * A mutation that refreshes the data it touches. Assets, projects and issues are intertwined (counts roll
 * up into projects; membership changes issue lists), so those invalidate together.
 */
export function useAction<TArgs = void, TResult = unknown>(
  fn: (args: TArgs) => Promise<TResult>,
  invalidate: 'findings' | 'github' | 'settings' | 'session' | 'pentests' = 'findings',
) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: async () => {
      const groups: Record<typeof invalidate, ReadonlyArray<readonly string[]>> = {
        findings: [keys.projects, ['assets']],
        github: [keys.github, keys.projects, ['assets']],
        settings: [keys.settings, keys.overview],
        session: [keys.session],
        pentests: [keys.pentests],
      };
      await Promise.all(groups[invalidate].map((queryKey) => client.invalidateQueries({ queryKey })));
    },
  });
}

/**
 * While someone sets spar up, looks at GitHub right away rather than at spar's next poll: when they come back
 * from merging a pull request and, with `often`, every 15 seconds.
 */
export function useSetupSync(on: boolean, often: boolean) {
  const client = useQueryClient();
  useEffect(() => {
    if (!on) return;
    const look = () => {
      if (document.visibilityState === 'visible') void api.sync().then(() => refreshSoon(client, keys.projects), () => undefined);
    };
    const timer = often ? setInterval(look, 15_000) : undefined;
    document.addEventListener('visibilitychange', look);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', look);
    };
  }, [on, often, client]);
}

/** Server-side work (sync, retry, scans) finishes in the background: look again once it has had a moment. */
export function refreshSoon(client: QueryClient, queryKey: readonly unknown[]) {
  setTimeout(() => void client.invalidateQueries({ queryKey }), 2_000);
}
