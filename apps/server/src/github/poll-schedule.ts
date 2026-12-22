import type { Config } from '../config.js';
import type { GitHubAppService } from './github-app.service.js';

const HOUR = 60 * 60 * 1000;

/**
 * Decides when a poll is due. Without webhooks spar polls every SPAR_POLL_INTERVAL_SECONDS; with working
 * webhooks GitHub reports changes as they happen, so polling is a safety net that runs at most hourly.
 * Checked on every tick, so creating or changing the App takes effect without a restart.
 */
export class PollSchedule {
  private last = 0;

  constructor(
    private readonly config: Config,
    private readonly github: GitHubAppService,
  ) {}

  /**
   * Ticks every SPAR_POLL_INTERVAL_SECONDS and runs `work` when a poll is due. Failures are logged, never
   * thrown: an unhandled rejection would stop the server. Returns the timer, for clearInterval on shutdown.
   */
  start(work: () => Promise<unknown>, log: (message: string) => void): NodeJS.Timeout | undefined {
    if (this.config.pollIntervalMs <= 0) return undefined;
    const tick = () => {
      if (this.due()) work().catch((e) => log((e as Error).message));
    };
    const timer = setInterval(tick, this.config.pollIntervalMs);
    timer.unref();
    tick();
    return timer;
  }

  due(now = Date.now()): boolean {
    const every = this.github.webhooksActive() ? Math.max(this.config.pollIntervalMs, HOUR) : this.config.pollIntervalMs;
    if (now - this.last < every - 1000) return false;
    this.last = now;
    return true;
  }
}
