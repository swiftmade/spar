import { describe, expect, it } from 'vitest';
import { loadConfig } from '../config.js';
import { weeklyScan } from './schedule.js';

describe('weekly scan time', () => {
  it('falls in the Monday 01:00–05:00 window, spread by repository id', () => {
    expect(weeklyScan(0, 'UTC')).toEqual({ cron: '0 1 * * 1', description: 'Monday 01:00 UTC' });
    expect(weeklyScan(239, 'UTC').cron).toBe('59 4 * * 1');
    expect(weeklyScan(240, 'UTC').cron).toBe('0 1 * * 1'); // wraps within the window
  });

  it('converts the local night to UTC with the standard offset, so the workflow never changes with the seasons', () => {
    expect(weeklyScan(0, 'Europe/Amsterdam')).toEqual({
      cron: '0 0 * * 1', // UTC+1 standard; in summer (UTC+2) this is 02:00 local, still overnight
      description: 'Monday 01:00 Europe/Amsterdam standard time, an hour later in summer time (Monday 00:00 UTC)',
    });
    expect(weeklyScan(0, 'Australia/Sydney').cron).toBe('0 15 * * 0'); // southern hemisphere: standard is UTC+10
    expect(weeklyScan(0, 'Asia/Tokyo')).toEqual({ cron: '0 16 * * 0', description: 'Monday 01:00 Asia/Tokyo (Sunday 16:00 UTC)' });
    expect(weeklyScan(30, 'America/Los_Angeles').cron).toBe('30 9 * * 1');
    expect(weeklyScan(0, 'Asia/Kolkata').cron).toBe('30 19 * * 0'); // half-hour offset
  });

  it('rejects an unknown SPAR_TIMEZONE at startup', () => {
    const base = { SPAR_URL: 'https://spar.acme.com', SPAR_SECRET_KEY: 'k'.repeat(32) };
    expect(loadConfig(base).timeZone).toBe('UTC');
    expect(() => loadConfig({ ...base, SPAR_TIMEZONE: 'Mars/Olympus' })).toThrow(/SPAR_TIMEZONE/);
  });
});
