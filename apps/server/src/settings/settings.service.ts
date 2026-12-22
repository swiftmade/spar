import { Inject, Injectable } from '@nestjs/common';
import { eq } from 'drizzle-orm';
import { SecretBox } from '../crypto/secret-box.js';
import { DB, type Db } from '../db/db.module.js';
import { settings } from '../db/schema.js';

const CLAUDE_KEY = 'claude_api_key';

@Injectable()
export class SettingsService {
  constructor(
    @Inject(DB) private readonly db: Db,
    private readonly box: SecretBox,
  ) {}

  /** What the UI may show about the Claude key: never the key itself. */
  claudeKeyStatus(): { configured: boolean; last4: string | null } {
    const key = this.claudeKey();
    return { configured: key !== null, last4: key ? key.slice(-4) : null };
  }

  /** The decrypted key, for the fix runner in a later milestone. */
  claudeKey(): string | null {
    const row = this.db.select().from(settings).where(eq(settings.key, CLAUDE_KEY)).get();
    return row ? this.box.decrypt(row.value) : null;
  }

  setClaudeKey(key: string): void {
    const value = this.box.encrypt(key);
    this.db
      .insert(settings)
      .values({ key: CLAUDE_KEY, value })
      .onConflictDoUpdate({ target: settings.key, set: { value } })
      .run();
  }

  removeClaudeKey(): void {
    this.db.delete(settings).where(eq(settings.key, CLAUDE_KEY)).run();
  }
}
