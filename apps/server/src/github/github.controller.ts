import { randomBytes } from 'node:crypto';
import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpCode,
  Inject,
  Logger,
  NotFoundException,
  Param,
  ParseIntPipe,
  Post,
  Query,
  Req,
  Res,
  UnauthorizedException,
} from '@nestjs/common';
import { asc } from 'drizzle-orm';
import type { Request, Response } from 'express';
import { cookieOptions } from '../auth/cookies.js';
import { safeEqual } from '../auth/password.js';
import { Public } from '../auth/session.guard.js';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { installations, repositories } from '../db/schema.js';
import { verifyWebhookSignature } from './github-api.js';
import { GitHubAppService } from './github-app.service.js';
import { ScanService } from '../scans/scan.service.js';
import { SETUP_BRANCH, WORKFLOW_PATH } from './setup-pr.js';
import { SyncService } from './sync.service.js';

const STATE_COOKIE = 'spar_manifest_state';
const STATE_COOKIE_PATH = '/api/github';
const GITHUB_LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;

@Controller('api/github')
export class GitHubController {
  private readonly log = new Logger(GitHubController.name);

  constructor(
    private readonly github: GitHubAppService,
    private readonly sync: SyncService,
    private readonly scans: ScanService,
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
  ) {}

  /** The GitHub connection: the App, its installations, and each repository's setup state. */
  @Get()
  status() {
    const repos = Map.groupBy(
      this.db
        .select({
          id: repositories.id,
          assetId: repositories.assetId,
          installationId: repositories.installationId,
          fullName: repositories.fullName,
          private: repositories.private,
          setupStatus: repositories.setupStatus,
          active: repositories.active,
          setupPrUrl: repositories.setupPrUrl,
          setupError: repositories.setupError,
        })
        .from(repositories)
        .orderBy(asc(repositories.fullName))
        .all(),
      (r) => r.installationId,
    );
    return {
      webhooks: this.github.webhooksActive(),
      app: this.github.appInfo(),
      installations: this.db
        .select()
        .from(installations)
        .orderBy(asc(installations.accountLogin))
        .all()
        .map((i) => ({
          id: i.id,
          account: i.accountLogin,
          suspended: i.suspended,
          settingsUrl: this.github.settingsUrl(i),
          repositories: (repos.get(i.id) ?? []).map(({ installationId: _, ...r }) => r),
        })),
    };
  }

  /** Starts App creation: the UI posts the returned manifest to GitHub. `org` creates the App under an organization. */
  @Get('manifest')
  manifest(@Query('org') org: string | undefined, @Res({ passthrough: true }) res: Response) {
    if (org && !GITHUB_LOGIN.test(org)) throw new BadRequestException('That is not a valid GitHub organization name.');
    const state = randomBytes(16).toString('hex');
    // GitHub requires the flow to finish within an hour.
    res.cookie(STATE_COOKIE, state, cookieOptions(this.config, { path: STATE_COOKIE_PATH, maxAge: 60 * 60 * 1000 }));
    return this.github.manifestForm(org || undefined, state);
  }

  /** GitHub redirects here after the App is created, with a one-time code for its credentials. */
  @Get('manifest/callback')
  async manifestCallback(
    @Query('code') code: string | undefined,
    @Query('state') state: string | undefined,
    @Req() req: Request,
    @Res() res: Response,
  ) {
    const expected = req.cookies?.[STATE_COOKIE];
    res.clearCookie(STATE_COOKIE, { path: STATE_COOKIE_PATH });
    if (!code || !state || !expected || !safeEqual(state, expected)) {
      return res.redirect('/?github_error=' + encodeURIComponent('The GitHub App setup expired or did not start here. Try again.'));
    }
    try {
      const app = await this.sync.connectApp(code);
      this.log.log(`Connected GitHub App ${app.slug} (id ${app.id}) owned by ${app.owner}`);
      // Straight on to installing it, where the user picks repositories.
      return res.redirect(this.github.installUrl(app.slug));
    } catch (e) {
      this.log.error(e);
      return res.redirect('/?github_error=' + encodeURIComponent('GitHub did not accept the App setup. Try again.'));
    }
  }

  /**
   * GitHub's setup URL: where users land after installing the App or changing its repositories.
   * Public, because whoever installs the App on GitHub may not have a spar account; requestSync never
   * trusts the id and throttles. Redirects at once: setting up many repositories takes longer than a
   * browser should wait.
   */
  @Public()
  @Get('installed')
  installed(@Query('installation_id') id: string | undefined, @Res() res: Response) {
    if (this.github.hasApp()) this.sync.requestSync(Number(id));
    return res.redirect('/?github_installed=1');
  }

  /** Looks at GitHub now instead of at the next poll: merged setup PRs, then finished scans. */
  @Post('sync')
  @HttpCode(202)
  syncNow() {
    this.sync.inBackground(this.sync.syncAll().then(() => this.scans.collectAll()));
  }

  @Post('repositories/:id/setup')
  @HttpCode(202)
  retrySetup(@Param('id', ParseIntPipe) id: number) {
    if (!this.sync.retrySetup(id)) throw new NotFoundException();
  }

  /** Forgets the connected App, to start over. The App itself stays on GitHub. */
  @Delete('app')
  @HttpCode(204)
  async disconnect() {
    await this.sync.disconnectApp();
  }

  @Public()
  @Post('webhook')
  @HttpCode(202)
  webhook(
    @Body() raw: unknown,
    @Headers('x-hub-signature-256') signature: string | undefined,
    @Headers('x-github-event') event: string | undefined,
  ) {
    // The body arrives unparsed (see bootstrap.ts): check the signature over the exact bytes, then parse.
    const secret = this.github.webhookSecret();
    if (!secret || !Buffer.isBuffer(raw) || !verifyWebhookSignature(secret, raw, signature)) {
      throw new UnauthorizedException('Bad webhook signature');
    }
    const body = JSON.parse(raw.toString('utf8')) as {
      action?: string;
      installation?: { id: number };
      pull_request?: { head?: { ref?: string } };
      workflow_run?: { path?: string };
      repository?: { id: number };
    };
    const installationId = body.installation?.id;
    if (!installationId) return;

    if (event === 'installation' && body.action === 'deleted') {
      this.sync.inBackground(this.sync.removeInstallation(installationId));
      return;
    }
    if (event === 'workflow_run' && body.action === 'completed' && body.workflow_run?.path === WORKFLOW_PATH && body.repository) {
      this.sync.inBackground(this.scans.collect(body.repository.id));
      return;
    }
    const relevant =
      event === 'installation' ||
      event === 'installation_repositories' ||
      (event === 'pull_request' && body.pull_request?.head?.ref === SETUP_BRANCH);
    if (relevant) {
      // Reply to GitHub right away; the sync runs in the background.
      this.sync.inBackground(this.sync.syncInstallation(installationId));
    }
  }
}
