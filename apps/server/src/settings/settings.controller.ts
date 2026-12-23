import { BadRequestException, Body, Controller, Delete, Get, HttpCode, Post, Put } from '@nestjs/common';
import { z } from 'zod';
import { parseBody } from '../validation.js';
import { AlertsService } from '../alerts/alerts.service.js';
import { SettingsService } from './settings.service.js';

const claudeKeyBody = z.object({
  key: z
    .string()
    .trim()
    .regex(/^sk-ant-[\w-]{20,}$/, 'This does not look like an Anthropic API key (sk-ant-…)'),
});

const webhookBody = z.object({ url: z.url({ protocol: /^https?$/, error: 'Paste the webhook URL (https://hooks.slack.com/…)' }).max(2000) });

@Controller('api/settings')
export class SettingsController {
  constructor(
    private readonly settings: SettingsService,
    private readonly alerts: AlertsService,
  ) {}

  @Get()
  get() {
    return { claudeKey: this.settings.claudeKeyStatus(), alerts: { ...this.settings.alertWebhookStatus(), lastError: this.alerts.lastError } };
  }

  @Put('claude-key')
  setClaudeKey(@Body() body: unknown) {
    this.settings.setClaudeKey(parseBody(claudeKeyBody, body).key);
    return { claudeKey: this.settings.claudeKeyStatus() };
  }

  @Delete('claude-key')
  @HttpCode(204)
  removeClaudeKey() {
    this.settings.removeClaudeKey();
  }

  /** Saves the webhook after a test message got through, so a typo is caught now and not at the first alert. */
  @Put('alert-webhook')
  async setAlertWebhook(@Body() body: unknown) {
    const { url } = parseBody(webhookBody, body);
    try {
      await this.alerts.post(url, '*spar* will post new critical and actively exploited issues here.');
    } catch (e) {
      throw new BadRequestException(`The test message did not get through: ${(e as Error).message}`);
    }
    this.settings.setAlertWebhook(url);
    return this.settings.alertWebhookStatus();
  }

  @Delete('alert-webhook')
  @HttpCode(204)
  removeAlertWebhook() {
    this.settings.removeAlertWebhook();
  }

  /** "No alerts, thanks": the overview stops suggesting them. Setting a webhook later still works. */
  @Post('alert-webhook/decline')
  @HttpCode(204)
  declineAlerts() {
    this.settings.declineAlerts();
  }

  @Post('alert-webhook/test')
  @HttpCode(204)
  async testAlertWebhook() {
    const url = this.settings.alertWebhook();
    if (!url) throw new BadRequestException('No webhook is set.');
    await this.alerts.post(url, 'A test from *spar*: alerts arrive here.').catch((e: Error) => {
      throw new BadRequestException(`The test message did not get through: ${e.message}`);
    });
  }
}
