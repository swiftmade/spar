import type { CookieOptions } from 'express';
import type { Config } from '../config.js';

/** Every spar cookie: unreadable by scripts, not sent on cross-site POSTs, HTTPS-only when spar is served over HTTPS. */
export const cookieOptions = (config: Config, extra: CookieOptions): CookieOptions => ({
  httpOnly: true,
  sameSite: 'lax',
  secure: config.secureCookies,
  ...extra,
});
