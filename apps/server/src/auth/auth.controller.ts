import { Body, Controller, Get, HttpCode, Inject, Post, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { z } from 'zod';
import { CONFIG, type Config } from '../config.js';
import { parseBody } from '../validation.js';
import { AuthService, normalizeEmail, SESSION_COOKIE, type SessionUser } from './auth.service.js';
import { cookieOptions } from './cookies.js';
import { CurrentUser, Public } from './session.guard.js';

const credentials = z.object({
  // Normalize before validating, so ' Admin@Acme.dev ' is accepted and stored as 'admin@acme.dev'.
  email: z.string().transform(normalizeEmail).pipe(z.email()),
  password: z.string().min(1).max(200),
});
const setupBody = credentials.extend({
  token: z.string().min(1),
  password: z.string().min(12, 'Use at least 12 characters').max(200),
});

@Controller('api')
export class AuthController {
  constructor(
    private readonly auth: AuthService,
    @Inject(CONFIG) private readonly config: Config,
  ) {}

  @Public()
  @Get('session')
  session(@CurrentUser() user: SessionUser | undefined) {
    const setupRequired = this.auth.setupRequired();
    return {
      setupRequired,
      setupTokenConfigured: setupRequired ? Boolean(this.config.setupToken) : undefined,
      user: user ? { email: user.email } : null,
    };
  }

  @Public()
  @Post('setup')
  async setup(@Body() body: unknown, @Res({ passthrough: true }) res: Response) {
    const { token, email, password } = parseBody(setupBody, body);
    const user = await this.auth.setup(token, email, password);
    this.startSession(res, user.id);
    return { user: { email: user.email } };
  }

  @Public()
  @Post('login')
  async login(@Body() body: unknown, @Res({ passthrough: true }) res: Response) {
    const { email, password } = parseBody(credentials, body);
    const user = await this.auth.login(email, password);
    this.startSession(res, user.id);
    return { user: { email: user.email } };
  }

  @Public()
  @Post('logout')
  @HttpCode(204)
  logout(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    this.auth.destroySession(req.cookies?.[SESSION_COOKIE]);
    res.clearCookie(SESSION_COOKIE, { path: '/' });
  }

  private startSession(res: Response, userId: number) {
    const { token, expiresAt } = this.auth.createSession(userId);
    res.cookie(SESSION_COOKIE, token, cookieOptions(this.config, { path: '/', expires: expiresAt }));
  }
}
