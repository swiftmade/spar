import { Body, Controller, HttpCode, Post } from '@nestjs/common';
import { z } from 'zod';
import { parseBody } from '../validation.js';
import { IssuesService } from './issues.service.js';

const issues = z.array(z.object({ assetId: z.number().int(), key: z.string().min(1).max(1000) })).min(1).max(5000);
const body = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('ignore'),
    issues,
    reason: z.string().trim().min(3, 'Say why, so others know later').max(500),
    /** file, asset: also what is found later (ignore-rules.ts). */
    scope: z.enum(['issue', 'file', 'asset']).default('issue'),
    days: z.number().int().min(1).max(366).optional(),
  }),
  /** Show it under Open whatever spar thinks, or let spar decide again. */
  z.object({ action: z.literal('keep'), issues, keep: z.boolean() }),
  z.object({ action: z.literal('fixed'), issues, note: z.string().trim().max(2000).optional() }),
  /** findings: only these of the issues, to undo a decision without touching what was decided before it. */
  z.object({ action: z.literal('reopen'), issues, findings: z.array(z.number().int()).max(50_000).optional() }),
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
    if (decision.action !== 'ignore') return { changed: this.issues.decide(decision.issues, decision) };
    const until = decision.days ? new Date(Date.now() + decision.days * 24 * 60 * 60 * 1000) : null;
    return { changed: this.issues.decide(decision.issues, { ...decision, until }) };
  }
}
