import { Body, Controller, HttpCode, Post } from '@nestjs/common';
import { z } from 'zod';
import { parseBody } from '../validation.js';
import { IssuesService } from './issues.service.js';

const issues = z.array(z.object({ assetId: z.number().int(), key: z.string().min(1).max(1000) })).min(1).max(5000);
const body = z.discriminatedUnion('action', [
  z.object({ action: z.literal('ignore'), issues, reason: z.string().trim().min(3, 'Say why, so others know later').max(500) }),
  z.object({ action: z.literal('fixed'), issues }),
  z.object({ action: z.literal('reopen'), issues }),
]);

/** Decisions about many issues at once, on any assets. */
@Controller('api/issues')
export class IssuesController {
  constructor(private readonly issues: IssuesService) {}

  /** Answers how many changed: one that a scan closed in the meantime is left as it is. */
  @Post()
  @HttpCode(200)
  update(@Body() input: unknown) {
    const decision = parseBody(body, input);
    return { changed: this.issues.decide(decision.issues, decision) };
  }
}
