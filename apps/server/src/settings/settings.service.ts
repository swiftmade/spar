import { Inject, Injectable } from '@nestjs/common';
import { eq } from 'drizzle-orm';
import { SecretBox } from '../crypto/secret-box.js';
import { DB, type Db } from '../db/db.module.js';
import { settings } from '../db/schema.js';

const CLAUDE_KEY = 'claude_api_key';
/** A Slack-compatible incoming webhook URL. It is a secret: anyone holding it can post to the channel. */
const ALERT_WEBHOOK = 'alert_webhook_url';
/** Someone answered "no" to setting up alerts; the overview then stops suggesting it. */
const ALERTS_DECLINED = 'alerts_declined';

/** Settings stored in the database. Secrets are encrypted with SPAR_SECRET_KEY and never sent back whole. */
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
    return this.secret(CLAUDE_KEY);
  }

  setClaudeKey(key: string): void {
    this.setSecret(CLAUDE_KEY, key);
  }

  removeClaudeKey(): void {
    this.remove(CLAUDE_KEY);
  }

  /** Where alerts go, as the UI may show it: the host only, since the path is the secret part. */
  alertWebhookStatus(): { configured: boolean; host: string | null } {
    const url = this.alertWebhook();
    return { configured: url !== null, host: url ? new URL(url).host : null };
  }

  alertWebhook(): string | null {
    return this.secret(ALERT_WEBHOOK);
  }

  setAlertWebhook(url: string): void {
    this.setSecret(ALERT_WEBHOOK, url);
  }

  removeAlertWebhook(): void {
    this.remove(ALERT_WEBHOOK);
  }

  alertsDeclined(): boolean {
    return !!this.db.select().from(settings).where(eq(settings.key, ALERTS_DECLINED)).get();
  }

  declineAlerts(): void {
    this.db.insert(settings).values({ key: ALERTS_DECLINED, value: '1' }).onConflictDoNothing().run();
  }

  private secret(key: string): string | null {
    const row = this.db.select().from(settings).where(eq(settings.key, key)).get();
    return row ? this.box.decrypt(row.value) : null;
  }

  private setSecret(key: string, plain: string): void {
    const value = this.box.encrypt(plain);
    this.db.insert(settings).values({ key, value }).onConflictDoUpdate({ target: settings.key, set: { value } }).run();
  }

  private remove(key: string): void {
    this.db.delete(settings).where(eq(settings.key, key)).run();
  }
}
