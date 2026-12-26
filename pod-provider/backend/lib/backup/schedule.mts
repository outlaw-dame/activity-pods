/**
 * When the backup runs: a five-field cron expression read in UTC (minute, hour, day of month, month, day of week),
 * with numbers, `*`, lists (`1,15`), ranges (`1-5`) and steps (`*\/6`, `0-30/10`). Day of week is 0-6 from Sunday (7
 * is also Sunday). As in cron, when both day fields are restricted a day matches if either does.
 */

/** A parsed expression: the allowed values of each field. */
export interface CronSchedule {
  expression: string;
  minutes: ReadonlySet<number>;
  hours: ReadonlySet<number>;
  daysOfMonth: ReadonlySet<number>;
  months: ReadonlySet<number>;
  daysOfWeek: ReadonlySet<number>;
  /** Whether each day field was `*`, which changes how the two combine. */
  anyDayOfMonth: boolean;
  anyDayOfWeek: boolean;
}

const FIELDS: [name: string, min: number, max: number][] = [
  ['minute', 0, 59],
  ['hour', 0, 23],
  ['day of month', 1, 31],
  ['month', 1, 12],
  ['day of week', 0, 7]
];

function parseField(text: string, name: string, min: number, max: number): Set<number> {
  const values = new Set<number>();
  for (const part of text.split(',')) {
    const match = /^(\*|(\d+)(?:-(\d+))?)(?:\/(\d+))?$/.exec(part);
    if (!match) throw new Error(`Invalid ${name} field "${text}"`);
    const step = match[4] === undefined ? 1 : Number(match[4]);
    let from = min;
    let to = max;
    if (match[1] !== '*') {
      from = Number(match[2]);
      to = match[3] === undefined ? (match[4] === undefined ? from : max) : Number(match[3]);
    }
    if (from < min || to > max || from > to || step < 1) throw new Error(`Invalid ${name} field "${text}"`);
    for (let value = from; value <= to; value += step) values.add(value);
  }
  return values;
}

/** Parse an expression; throws with the offending field on a malformed one. */
export function parseCron(expression: string): CronSchedule {
  const parts = expression.trim().split(/\s+/);
  if (parts.length !== 5) throw new Error(`A cron expression has 5 fields, "${expression}" has ${parts.length}`);
  const sets = parts.map((part, i) => {
    const [name, min, max] = FIELDS[i] as [string, number, number];
    return parseField(part, name, min, max);
  }) as [Set<number>, Set<number>, Set<number>, Set<number>, Set<number>];
  if (sets[4].has(7)) sets[4].add(0);
  return {
    expression: parts.join(' '),
    minutes: sets[0],
    hours: sets[1],
    daysOfMonth: sets[2],
    months: sets[3],
    daysOfWeek: sets[4],
    anyDayOfMonth: parts[2] === '*',
    anyDayOfWeek: parts[4] === '*'
  };
}

function dayMatches(schedule: CronSchedule, date: Date): boolean {
  const dom = schedule.daysOfMonth.has(date.getUTCDate());
  const dow = schedule.daysOfWeek.has(date.getUTCDay());
  if (schedule.anyDayOfMonth && schedule.anyDayOfWeek) return true;
  if (schedule.anyDayOfMonth) return dow;
  if (schedule.anyDayOfWeek) return dom;
  return dom || dow;
}

/** The first matching minute strictly after `after`, or null if none within about four years (e.g. 31 February). */
export function nextRun(schedule: CronSchedule, after: Date): Date | null {
  const t = new Date(after.getTime());
  t.setUTCSeconds(0, 0);
  t.setUTCMinutes(t.getUTCMinutes() + 1);
  const limit = after.getTime() + 4 * 366 * 24 * 60 * 60 * 1000;
  while (t.getTime() <= limit) {
    if (!schedule.months.has(t.getUTCMonth() + 1)) {
      t.setUTCMonth(t.getUTCMonth() + 1, 1);
      t.setUTCHours(0, 0, 0, 0);
      continue;
    }
    if (!dayMatches(schedule, t)) {
      t.setUTCDate(t.getUTCDate() + 1);
      t.setUTCHours(0, 0, 0, 0);
      continue;
    }
    if (!schedule.hours.has(t.getUTCHours())) {
      t.setUTCHours(t.getUTCHours() + 1, 0, 0, 0);
      continue;
    }
    if (!schedule.minutes.has(t.getUTCMinutes())) {
      t.setUTCMinutes(t.getUTCMinutes() + 1, 0, 0);
      continue;
    }
    return t;
  }
  return null;
}
