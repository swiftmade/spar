import { Body, Controller, Delete, Get, HttpCode, Put } from '@nestjs/common';
import { z } from 'zod';
import { parseBody } from '../validation.js';
import { SettingsService } from './settings.service.js';

const claudeKeyBody = z.object({
  key: z
    .string()
    .trim()
    .regex(/^sk-ant-[\w-]{20,}$/, 'This does not look like an Anthropic API key (sk-ant-…)'),
});

@Controller('api/settings')
export class SettingsController {
  constructor(private readonly settings: SettingsService) {}

  @Get()
  get() {
    return { claudeKey: this.settings.claudeKeyStatus() };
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
}
