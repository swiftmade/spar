import { createHash } from 'node:crypto';
import type { Repository } from '../db/schema.js';
import { type GitHubApi, isStatus, openPullRequests, orNull } from './github-api.js';
import { weeklyScan } from './schedule.js';

export const WORKFLOW_FILE = 'spar.yml';
export const WORKFLOW_PATH = `.github/workflows/${WORKFLOW_FILE}`;
export const SETUP_BRANCH = 'spar/setup';

export type SetupState = Pick<Repository, 'setupStatus'> &
  Partial<Pick<Repository, 'setupPrNumber' | 'setupPrUrl' | 'setupError' | 'setupPrWorkflowHash' | 'workflowHash'>>;

export interface SetupOptions {
  actionRef: string;
  serverUrl: string;
  timeZone: string;
}

type RepoFields = Pick<Repository, 'id' | 'fullName' | 'defaultBranch'>;

/**
 * The workflow spar adds to each repository, and a hash of it. When spar's version differs from what a
 * repository has (a new release, another time zone), spar proposes an update PR. All scan logic lives in the
 * action it calls, so most spar releases do not change it.
 */
export function expectedWorkflow(repo: RepoFields, { actionRef, serverUrl, timeZone }: SetupOptions) {
  const scan = weeklyScan(repo.id, timeZone);
  const content = `# Added by spar (${serverUrl}). Scans run here, in your CI; spar collects the results through
# the GitHub API, so your code never leaves GitHub.
name: spar

on:
  pull_request:
  push:
    branches: [${JSON.stringify(repo.defaultBranch)}]
  schedule:
    - cron: "${scan.cron}" # weekly scan: ${scan.description}
  workflow_dispatch:
    inputs:
      job:
        description: spar job id (set by spar when it starts a scan or a fix)
        required: false
        type: string

permissions:
  contents: read

concurrency:
  group: spar-\${{ github.ref }}-\${{ inputs.job || github.event_name }}
  cancel-in-progress: true

jobs:
  spar:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          # Full history on pull requests, to report only issues the PR introduces, and on the weekly scan, to find
          # secrets in it.
          fetch-depth: \${{ (github.event_name == 'pull_request' || github.event_name == 'schedule') && '0' || '1' }}
      - uses: ${actionRef}
        with:
          job: \${{ inputs.job }}
`;
  return { content, hash: createHash('sha256').update(content).digest('hex').slice(0, 16), scanTime: scan.description };
}

const PR_BODY = (update: boolean, scanTime: string) =>
  (update
    ? `This PR updates spar's workflow, \`${WORKFLOW_PATH}\`, to the version this spar server expects.`
    : `This PR adds spar's workflow, \`${WORKFLOW_PATH}\`.`) +
  `

**What it does once merged:** runs open-source security scanners (trivy, opengrep, gitleaks) in this repository's GitHub Actions on pull requests, on pushes to the default branch and once a week overnight (${scanTime}). The weekly scan also looks for secrets in the git history. spar collects the results through the GitHub API.

**What it does not do:** spar never clones your code. It reads the scan results, which include the lines a code finding points at. The workflow has read-only access to the repository.

` +
  (update
    ? 'Merge it to keep spar working here. Close it to keep your version; spar will not propose it again unless you ask it to.'
    : 'Merge it to turn spar on for this repository. Close it to leave this repository out; spar will not open it again unless you ask it to.');

/**
 * Brings a repository to the point where spar's current workflow is on the default branch, or proposed in
 * an open PR. Adds the workflow, or updates an outdated one. Only uses the REST API: spar never clones code.
 */
export async function openSetupPr(api: GitHubApi, auth: string, repo: RepoFields, opts: SetupOptions): Promise<SetupState> {
  const r = `/repos/${repo.fullName}`;
  const branch = encodeURIComponent(repo.defaultBranch);
  const expected = expectedWorkflow(repo, opts);

  const current = await orNull(api.request<{ content: string; sha: string }>('GET', `${r}/contents/${WORKFLOW_PATH}?ref=${branch}`, { auth }));
  if (current && Buffer.from(current.content, 'base64').toString('utf8') === expected.content) {
    return { setupStatus: 'installed', workflowHash: expected.hash, setupError: null };
  }
  const update = current !== null;

  const open = await openPullRequests(api, auth, repo.fullName, repo.fullName.split('/')[0], SETUP_BRANCH);
  if (open[0]) {
    // An earlier proposal is still open: it is what the user is reviewing, so follow it rather than replace it.
    return { setupStatus: 'pr_open', setupPrNumber: open[0].number, setupPrUrl: open[0].html_url, setupError: null };
  }

  const base = await api
    .request<{ object: { sha: string } }>('GET', `${r}/git/ref/heads/${branch}`, { auth })
    .catch((e: unknown) => {
      // GitHub answers 409 for a repository without commits: a PR needs a branch to start from.
      if (isStatus(e, 409)) throw new Error('The repository is empty. Push a first commit; spar opens the PR on its next sync.');
      throw e;
    });
  try {
    await api.request('POST', `${r}/git/refs`, { auth, body: { ref: `refs/heads/${SETUP_BRANCH}`, sha: base.object.sha } });
  } catch (e) {
    if (!isStatus(e, 422)) throw e;
    // The branch is left over from an earlier, closed PR: start it again from the default branch.
    await api.request('PATCH', `${r}/git/refs/heads/${SETUP_BRANCH}`, { auth, body: { sha: base.object.sha, force: true } });
  }

  await api.request('PUT', `${r}/contents/${WORKFLOW_PATH}`, {
    auth,
    body: {
      message: update ? "Update spar's security scanning workflow" : 'Add spar security scanning workflow',
      content: Buffer.from(expected.content).toString('base64'),
      branch: SETUP_BRANCH,
      // The branch was just reset to the default branch, so the file there is the one read above.
      ...(current ? { sha: current.sha } : {}),
    },
  });

  const pr = await api.request<{ number: number; html_url: string }>('POST', `${r}/pulls`, {
    auth,
    body: {
      title: update ? "Update spar's security scanning workflow" : 'Add spar security scanning',
      head: SETUP_BRANCH,
      base: repo.defaultBranch,
      body: PR_BODY(update, expected.scanTime),
    },
  });
  return {
    setupStatus: 'pr_open',
    setupPrNumber: pr.number,
    setupPrUrl: pr.html_url,
    setupPrWorkflowHash: expected.hash,
    setupError: null,
  };
}

/** Follows a setup PR: merged means spar is installed; closed unmerged means the user declined, until they reopen it. */
export async function checkSetupPr(
  api: GitHubApi,
  auth: string,
  repo: Pick<Repository, 'fullName' | 'setupPrNumber' | 'setupPrWorkflowHash'>,
): Promise<SetupState> {
  const pr = await api.request<{ state: string; merged: boolean }>(
    'GET',
    `/repos/${repo.fullName}/pulls/${repo.setupPrNumber}`,
    { auth },
  );
  if (pr.merged) return { setupStatus: 'installed', workflowHash: repo.setupPrWorkflowHash, setupError: null };
  return { setupStatus: pr.state === 'closed' ? 'pr_closed' : 'pr_open', setupError: null };
}
