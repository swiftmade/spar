import { createHash, randomBytes } from 'node:crypto';
import {
  ConflictException,
  ForbiddenException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { and, eq, gt, lt } from 'drizzle-orm';
import { CONFIG, type Config } from '../config.js';
import { DB, type Db } from '../db/db.module.js';
import { sessions, users } from '../db/schema.js';
import { hashPassword, safeEqual, verifyPassword } from './password.js';

export const SESSION_COOKIE = 'spar_session';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export interface SessionUser {
  id: number;
  email: string;
}

/** Every email spar stores, looks up or keys a lockout by goes through this, so case and stray spaces never make two accounts or dodge a lockout. */
export const normalizeEmail = (email: string) => email.trim().toLowerCase();

const hashToken = (token: string) => createHash('sha256').update(token).digest('hex');

const MAX_FAILED_LOGINS = 10;
const LOCKOUT_MS = 15 * 60 * 1000;
const MAX_TRACKED_EMAILS = 10_000;

@Injectable()
export class AuthService {
  /** Failed logins per email, kept in memory: enough to stop password guessing on a single-replica server. */
  private readonly failedLogins = new Map<string, { count: number; since: number }>();
  private readonly dummyHash = hashPassword('spar-dummy-password');

  constructor(
    @Inject(DB) private readonly db: Db,
    @Inject(CONFIG) private readonly config: Config,
  ) {}

  setupRequired(): boolean {
    return !this.db.select({ id: users.id }).from(users).limit(1).get();
  }

  /** Creates the first admin. Only possible while no user exists, and only with SPAR_SETUP_TOKEN. */
  async setup(token: string, rawEmail: string, password: string): Promise<SessionUser> {
    const email = normalizeEmail(rawEmail);
    if (!this.config.setupToken) {
      throw new ForbiddenException('SPAR_SETUP_TOKEN is not set on the server. Set it and restart spar.');
    }
    if (!safeEqual(token, this.config.setupToken)) throw new ForbiddenException('Wrong setup token.');
    const passwordHash = await hashPassword(password);
    // Check and insert in one synchronous transaction, so two concurrent requests cannot both create an admin.
    return this.db.transaction((tx) => {
      if (tx.select({ id: users.id }).from(users).limit(1).get()) {
        throw new ConflictException('spar is already set up.');
      }
      return tx.insert(users).values({ email, passwordHash }).returning({ id: users.id, email: users.email }).get();
    });
  }

  async login(rawEmail: string, password: string): Promise<SessionUser> {
    const email = normalizeEmail(rawEmail);
    // Count the attempt before the (slow, async) password check, so parallel guesses cannot all
    // read the same count and slip past the limit.
    const now = Date.now();
    let attempts = this.failedLogins.get(email);
    if (!attempts || now - attempts.since >= LOCKOUT_MS) attempts = { count: 0, since: now };
    if (attempts.count >= MAX_FAILED_LOGINS) {
      const minutes = Math.ceil((attempts.since + LOCKOUT_MS - now) / 60_000);
      throw new HttpException(`Too many failed attempts. Try again in ${minutes} minutes.`, HttpStatus.TOO_MANY_REQUESTS);
    }
    attempts.count++;
    this.failedLogins.delete(email); // re-insert, so the map stays ordered oldest-first for eviction
    this.failedLogins.set(email, attempts);
    this.evictOldest();

    const user = this.db.select().from(users).where(eq(users.email, email)).get();
    // Hash even for an unknown email, so response time does not reveal which emails have accounts.
    const valid = await verifyPassword(password, user?.passwordHash ?? (await this.dummyHash));
    if (!user || !valid) throw new UnauthorizedException('Wrong email or password.');
    this.failedLogins.delete(email);
    return { id: user.id, email: user.email };
  }

  /**
   * Bounds memory under a flood of random emails by dropping the least recently tried emails. A large
   * enough flood can therefore push out an older lockout; bounded memory matters more.
   */
  private evictOldest(): void {
    for (const email of this.failedLogins.keys()) {
      if (this.failedLogins.size <= MAX_TRACKED_EMAILS) break;
      this.failedLogins.delete(email);
    }
  }

  createSession(userId: number): { token: string; expiresAt: Date } {
    const token = randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
    this.db.delete(sessions).where(lt(sessions.expiresAt, new Date())).run();
    this.db.insert(sessions).values({ id: hashToken(token), userId, expiresAt }).run();
    return { token, expiresAt };
  }

  userForSession(token: string | undefined): SessionUser | null {
    if (!token) return null;
    const row = this.db
      .select({ id: users.id, email: users.email })
      .from(sessions)
      .innerJoin(users, eq(users.id, sessions.userId))
      .where(and(eq(sessions.id, hashToken(token)), gt(sessions.expiresAt, new Date())))
      .get();
    return row ?? null;
  }

  destroySession(token: string | undefined): void {
    if (token) this.db.delete(sessions).where(eq(sessions.id, hashToken(token))).run();
  }
}
