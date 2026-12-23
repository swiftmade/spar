const MINUTES_PER_WEEK = 7 * 24 * 60;
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

/** Weekly scans run in this local window, Monday 01:00–05:00, so fresh findings are waiting at the start of the week. */
const WINDOW_START = 1 * 24 * 60 + 1 * 60; // Monday 01:00, in minutes since Sunday 00:00
const WINDOW_LENGTH = 4 * 60;

/** Minutes the time zone is ahead of UTC at `at` (e.g. 60 for Europe/Amsterdam in winter). */
function utcOffsetMinutes(timeZone: string, at: Date): number {
  const name = new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: 'longOffset' })
    .formatToParts(at)
    .find((p) => p.type === 'timeZoneName')!.value; // "GMT+01:00", or "GMT" for UTC
  const m = /GMT([+-])(\d{2}):(\d{2})/.exec(name);
  return m ? (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])) : 0;
}

const clock = (minutesOfWeek: number) => {
  const day = Math.floor(minutesOfWeek / 1440);
  const hour = Math.floor((minutesOfWeek % 1440) / 60);
  const minute = minutesOfWeek % 60;
  return { day, hour, minute, label: `${DAYS[day]} ${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}` };
};

/**
 * The time zone's standard (non-daylight-saving) offset: the smaller of its January and July offsets,
 * which covers both hemispheres.
 */
function offsets(timeZone: string): { standard: number; observesDst: boolean } {
  const year = new Date().getUTCFullYear();
  const january = utcOffsetMinutes(timeZone, new Date(Date.UTC(year, 0, 1)));
  const july = utcOffsetMinutes(timeZone, new Date(Date.UTC(year, 6, 1)));
  return { standard: Math.min(january, july), observesDst: january !== july };
}

/**
 * The weekly scan time for a repository: somewhere in the night window, spread by repository id so an
 * org's repositories do not all start at once. GitHub Actions cron is always UTC, so the local time is
 * converted with the time zone's standard offset. While daylight saving is in effect the scan therefore runs
 * an hour later locally (still overnight), and the workflow never changes with the seasons, which would
 * otherwise mean an update PR in every repository twice a year.
 */
export function weeklyScan(repoId: number, timeZone: string): { cron: string; description: string } {
  const local = WINDOW_START + (repoId % WINDOW_LENGTH);
  const { standard, observesDst } = offsets(timeZone);
  const utc = clock((((local - standard) % MINUTES_PER_WEEK) + MINUTES_PER_WEEK) % MINUTES_PER_WEEK);
  const description =
    timeZone === 'UTC'
      ? `${clock(local).label} UTC`
      : `${clock(local).label} ${timeZone}${observesDst ? ' standard time, an hour later in summer time' : ''} (${utc.label} UTC)`;
  return { cron: `${utc.minute} ${utc.hour} * * ${utc.day}`, description };
}

export function isTimeZone(value: string): boolean {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: value });
    return true;
  } catch {
    return false;
  }
}
