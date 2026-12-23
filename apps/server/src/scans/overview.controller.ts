import { Controller, Get } from '@nestjs/common';
import { AlertsService } from '../alerts/alerts.service.js';
import { SettingsService } from '../settings/settings.service.js';
import { groupFixes, isUrgent } from './fixes.js';
import { ALL, IssuesService } from './issues.service.js';

const countBy = <T, K extends string>(items: T[], key: (item: T) => K) => Object.fromEntries([...Map.groupBy(items, key)].map(([k, list]) => [k, list.length])) as Partial<Record<K, number>>;

/** Fixes shown before "n more"; a sixth is shown rather than linked to, as it takes the same room. */
const SHOWN = 5;

/**
 * What the home screen says: whether anything needs someone, and the numbers for the week. Only totals and
 * the few most pressing fixes, however many issues there are.
 */
@Controller('api/overview')
export class OverviewController {
  constructor(
    private readonly issues: IssuesService,
    private readonly settings: SettingsService,
    private readonly alerts: AlertsService,
  ) {}

  @Get()
  get() {
    const { issues: open, autoIgnored } = this.issues.page({ assets: this.issues.scopeOf(ALL) }, 'open');
    const urgent = groupFixes(open).filter(isUrgent);
    const { configured } = this.settings.alertWebhookStatus();
    return {
      urgent: { count: urgent.length, fixes: urgent.slice(0, urgent.length === SHOWN + 1 ? urgent.length : SHOWN).map(({ issues, ...fix }) => ({ ...fix, issueCount: issues.length })) },
      open: open.length,
      severities: countBy(open, (i) => i.severity),
      autoIgnored,
      week: { new: open.filter((i) => i.isNew).length, fixed: this.issues.fixedThisWeek() },
      alerts: { configured, declined: this.settings.alertsDeclined(), lastError: configured ? this.alerts.lastError : null },
    };
  }
}
