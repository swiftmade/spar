import { Inject, Injectable } from '@nestjs/common';
import { and, eq, inArray } from 'drizzle-orm';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { assetSources, findings, pullRequestReviews, type Repository, SEVERITIES } from '../db/schema.js';
import { openPullRequests, orNull } from '../github/github-api.js';
import { GitHubAppService } from '../github/github-app.service.js';
import { LICENSES_TOOL } from '../licenses/licenses.service.js';
import { countIssues, describeIssue, groupIssues, SEVERITY_RANK } from '../scans/grouping.js';
import { autoReason, seenOutsideTests } from '../scans/auto-ignore.js';
import { ruleFinder } from '../scans/ignore-rules.js';
import type { NormalizedFinding, ScanResults } from '../scans/results.js';

/** The parts of a workflow run a review needs. `pull_requests` is empty for PRs from forks. */
export interface PrRun {
  id: number;
  head_sha: string;
  head_branch: string | null;
  html_url: string;
  updated_at: string;
  pull_requests?: Array<{ number: number }>;
  head_repository?: { owner?: { login?: string } } | null;
}

const MARKER = '<!-- spar:review -->';
const MAX_LISTED = 25;
const ICON: Record<string, string> = { critical: '🔴', high: '🟠', medium: '🟡', low: '⚪', info: '⚪' };
const KIND: Record<string, string> = { dependency: 'Dependency', license: 'License', code: 'Code', secret: 'Secret', iac: 'Infrastructure' };

/**
 * Reviews a pull request's scan: what it adds that the default branch does not already have, and what it
 * fixes. Keeps one comment per PR, edited in place, and stays silent on a PR that never had anything to report.
 */
@Injectable()
export class ReviewService {
  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
    private readonly github: GitHubAppService,
  ) {}

  /** Returns a note for the scan run record. */
  async review(repo: Repository, run: PrRun, results: ScanResults, auth: string): Promise<string> {
    const number = run.pull_requests?.[0]?.number ?? (await this.findForkPr(repo, run, auth));
    if (!number) return 'Pull request scan, but its pull request was not found (closed already?).';

    // Compare with the default branch as spar knows it: findings open or ignored there are not news. An open secret
    // that is gone from the code there is: this PR puts it back.
    const baseline = this.db
      .select({ fingerprint: findings.fingerprint, issueKey: findings.issueKey, tool: findings.tool, kind: findings.kind, status: findings.status, goneAt: findings.goneAt })
      .from(findings)
      .where(and(eq(findings.assetId, repo.assetId), inArray(findings.status, ['open', 'ignored'])))
      .all();
    const known = new Set(baseline.filter((f) => f.status === 'ignored' || !f.goneAt).map((f) => f.fingerprint));
    // Until licenses were checked on the default branch, spar cannot tell which ones the PR brings.
    const licensesKnown = !!this.db.select().from(assetSources).where(and(eq(assetSources.assetId, repo.assetId), eq(assetSources.source, LICENSES_TOOL))).get();
    // Whatever its status: a key that was once in the app is real, also where this PR puts it in a test.
    const real = new Set(
      this.db
        .select({ fingerprint: findings.fingerprint, kind: findings.kind, file: findings.file, details: findings.details, seenOutsideTests: findings.seenOutsideTests })
        .from(findings)
        .where(and(eq(findings.assetId, repo.assetId), eq(findings.kind, 'secret')))
        .all()
        .filter(seenOutsideTests)
        .map((f) => f.fingerprint),
    );
    const ruleFor = ruleFinder(this.db, repo.assetId);
    const added = results.findings
      .filter((f) => !known.has(f.fingerprint) && !ruleFor(f) && !autoReason({ ...f, seenOutsideTests: real.has(f.fingerprint) }, { host: false, knownExploited: false, epss: null }) && (licensesKnown || f.kind !== 'license'))
      .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.title.localeCompare(b.title));
    // "Fixed" needs a full scan: opengrep only reports what a PR introduces, so only trivy and gitleaks count.
    const reported = new Set(results.findings.map((f) => f.fingerprint));
    const fullScan = new Set<string>(results.completed.filter((t) => t !== 'opengrep'));
    // Counted as issues, like everywhere else: a vulnerable package once, however many CVEs. An issue is fixed
    // only when every one of its open findings is gone, so bumping a package past one of three CVEs is not a fix.
    // Nor is taking a secret out of the code: it works until someone rotates it.
    const issues = groupIssues(added);
    const newIssues = issues.length;
    const fixedIssues = groupIssues(baseline.filter((f) => f.status === 'open' && f.kind !== 'secret')).filter((group) =>
      group.every((f) => fullScan.has(f.tool) && !reported.has(f.fingerprint)),
    ).length;

    const previous = this.db
      .select()
      .from(pullRequestReviews)
      .where(and(eq(pullRequestReviews.repositoryId, repo.id), eq(pullRequestReviews.number, number)))
      .get();
    if (previous && previous.runId > run.id) return `Pull request #${number}: a newer scan was already reviewed.`;
    if (!previous && newIssues === 0) return `Pull request #${number}: nothing new, no comment needed.`;

    const body = this.comment(repo, run, issues, fixedIssues, results.failed);
    const commentId = await this.upsertComment(repo, number, previous?.commentId ?? null, body, auth);
    const values = {
      commentId,
      headSha: run.head_sha,
      runId: run.id,
      newCount: newIssues,
      fixedCount: fixedIssues,
      updatedAt: new Date(run.updated_at),
    };
    this.db
      .insert(pullRequestReviews)
      .values({ repositoryId: repo.id, number, ...values })
      .onConflictDoUpdate({ target: [pullRequestReviews.repositoryId, pullRequestReviews.number], set: values })
      .run();
    return `Pull request #${number}: ${newIssues} new, ${fixedIssues} fixed.`;
  }

  /** Fork PRs are missing from the run's `pull_requests`; find them by the fork's owner and branch. */
  private async findForkPr(repo: Repository, run: PrRun, auth: string): Promise<number | null> {
    const owner = run.head_repository?.owner?.login;
    if (!owner || !run.head_branch) return null;
    const prs = await openPullRequests(this.github.api, auth, repo.fullName, owner, run.head_branch);
    return prs.find((p) => p.head.sha === run.head_sha)?.number ?? prs[0]?.number ?? null;
  }

  private async upsertComment(repo: Repository, number: number, commentId: number | null, body: string, auth: string) {
    if (commentId) {
      // null: someone deleted it, so post a new one.
      const edited = await orNull(this.github.api.request('PATCH', `/repos/${repo.fullName}/issues/comments/${commentId}`, { auth, body: { body } }));
      if (edited !== null) return commentId;
    }
    const created = await this.github.api.request<{ id: number }>('POST', `/repos/${repo.fullName}/issues/${number}/comments`, {
      auth,
      body: { body },
    });
    return created.id;
  }

  private comment(repo: Repository, run: PrRun, issues: NormalizedFinding[][], fixedCount: number, failed: string[]): string {
    const link = (f: NormalizedFinding) => {
      if (!f.file) return '';
      const anchor = f.line ? `#L${f.line}` : '';
      return `[\`${f.file}${f.line ? `:${f.line}` : ''}\`](${this.config.githubUrl}/${repo.fullName}/blob/${run.head_sha}/${f.file}${anchor})`;
    };
    const lines = [MARKER, '### spar security review', ''];
    if (issues.length === 0) {
      lines.push('✅ **No new security findings** in the latest changes.');
    } else {
      // One row per thing to do: a vulnerable package once, with all its CVEs, at its worst severity.
      const bySeverity = countIssues(issues.flat());
      const counts = SEVERITIES.filter((s) => bySeverity[s])
        .map((s) => `${bySeverity[s]} ${s}`)
        .join(', ');
      lines.push(`This pull request adds **${issues.length} new issue${issues.length === 1 ? '' : 's'}** (${counts}).`, '');
      lines.push('| | Issue | Where |', '|---|---|---|');
      for (const group of issues.slice(0, MAX_LISTED)) {
        const [f] = group;
        const issue = describeIssue(group);
        const text = issue.package
          ? `**Dependency:** \`${escape(issue.package)}\` ${issue.installed ?? ''}: ${group.length === 1 ? escape(f.title) : `${group.length} known vulnerabilities`} (${group.map((g) => g.ruleId).join(', ')})${issue.upgradeTo ? ` · upgrade to \`${issue.upgradeTo}\`` : ''}`
          : `**${KIND[f.kind]}:** ${escape(f.title)}`;
        lines.push(`| ${ICON[issue.severity]} ${issue.severity} | ${text} | ${link(f)} |`);
      }
      if (issues.length > MAX_LISTED) lines.push('', `…and ${issues.length - MAX_LISTED} more.`);
    }
    if (fixedCount > 0) lines.push('', `🎉 It also fixes **${fixedCount}** existing issue${fixedCount === 1 ? '' : 's'}.`);
    if (failed.length) lines.push('', `⚠️ ${failed.join(', ')} did not complete in this run, so its results are missing.`);
    lines.push(
      '',
      `<sub>Scanned \`${run.head_sha.slice(0, 7)}\` · [run](${run.html_url}) · [all findings in spar](${this.config.url}/#/assets/${repo.assetId}) · this comment updates on every push</sub>`,
    );
    return lines.join('\n');
  }
}

/** Keeps scanner text from breaking the table or pinging people. */
const escape = (s: string) => s.replace(/\|/g, '\\|').replace(/@/g, '@\u200b').replace(/\n/g, ' ');
