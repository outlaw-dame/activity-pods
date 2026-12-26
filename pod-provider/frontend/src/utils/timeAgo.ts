const STEPS: [Intl.RelativeTimeFormatUnit, number][] = [
  ['year', 365 * 86400],
  ['month', 30 * 86400],
  ['week', 7 * 86400],
  ['day', 86400],
  ['hour', 3600],
  ['minute', 60]
];

/** How long ago a date was, short and in the reader's language ("3 min. ago"); null when it isn't a date. */
export const timeAgo = (date: string | null | undefined, locale: string, now = Date.now()): string | null => {
  const at = Date.parse(date ?? '');
  if (Number.isNaN(at)) return null;
  // A clock that runs a little ahead is "now", never "in 2 minutes".
  const seconds = Math.max(0, (now - at) / 1000);
  const format = new Intl.RelativeTimeFormat(locale, { numeric: 'auto', style: 'short' });
  const step = STEPS.find(([, size]) => seconds >= size);
  return step ? format.format(-Math.floor(seconds / step[1]), step[0]) : format.format(0, 'second');
};
