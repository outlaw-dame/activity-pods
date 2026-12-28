/** What the Overview's Bandwidth and Storage cards say about GET provider/usage. */

/** null is a time nothing was measured. */
export type History = (number | null)[];
export interface PodUsage {
  webId: string;
  name: string;
  bytes: number;
  history: History;
}
export interface UsageOfSource {
  day: number;
  month: number;
}
export interface ProviderUsage {
  bandwidth: {
    hours: ({ at: string; sent: number; received: number } | null)[];
    total: number;
    averagePerHour: number;
    pods: PodUsage[];
    /** The last 30 days (UTC); a server from before they were kept leaves them out. */
    days?: ({ at: string; sent: number; received: number } | null)[];
    /** The parts of the totals above; null for a server that couldn't tell. */
    sources?: { pods: UsageOfSource; federation: UsageOfSource | null; cdn?: UsageOfSource | null };
    /** Media on the CDN that is no Pod's own, in the last 24 hours; without it the Pods' numbers leave out the CDN. */
    media?: { remote: number; other: number } | null;
  } | null;
  storage: {
    measuredAt: string;
    /** Everything measured, and its parts; null for a part that wasn't. */
    bytes: number;
    sources: { files: number; database: number | null; media: number | null };
    /** The disk of the uploads and repositories. */
    used: number;
    total: number;
    /** Whether the ATProto repositories are in the numbers. */
    repositories: boolean;
    days: ({ at: string; bytes: number } | null)[];
    pods: PodUsage[];
    other: number;
  } | null;
}

/** What the measured days add up to, and the first of them; `since` is null when there is none. */
export const sumOfDays = (
  days: ({ at: string; sent: number; received: number } | null)[]
): { bytes: number; since: string | null } => ({
  bytes: days.reduce((total, day) => total + (day ? day.sent + day.received : 0), 0),
  since: days.find(day => day !== null)?.at ?? null
});

const UNITS = ['byte', 'kilobyte', 'megabyte', 'gigabyte', 'terabyte', 'petabyte'];

/** A size in the reader's language, with three digits at most: "1.12 TB". */
export const formatBytes = (bytes: number, locale: string): string => {
  let value = Math.max(0, bytes);
  let unit = 0;
  // 999.5 would read as 1,000.
  while (value >= 999.5 && unit < UNITS.length - 1) {
    value /= 1000;
    unit += 1;
  }
  const maximumFractionDigits = unit === 0 || value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return new Intl.NumberFormat(locale, {
    style: 'unit',
    unit: UNITS[unit],
    unitDisplay: 'short',
    maximumFractionDigits
  }).format(value);
};

/** A share in whole percent; anything used at all is never shown as 0%. */
export const formatShare = (part: number, whole: number, locale: string): string => {
  const share = whole > 0 ? Math.min(1, part / whole) : 0;
  const percent = new Intl.NumberFormat(locale, { style: 'percent' });
  return share > 0 && share < 0.01 ? `<${percent.format(0.01)}` : percent.format(share);
};

/**
 * The line and the area under it, in a box of `width` by `height`, for values from 0 to `max`. The line breaks where
 * nothing was measured, and a lone measurement is a short level line, so that it can be seen.
 */
export const chartPaths = (
  values: History,
  max: number,
  width: number,
  height: number
): { line: string; area: string } => {
  const step = width / Math.max(1, values.length - 1);
  const round = (value: number) => Number(value.toFixed(2));
  const y = (value: number) => round(height - (max > 0 ? Math.min(1, value / max) : 0) * height);
  const runs: [number, number][][] = [];
  values.forEach((value, index) => {
    if (value === null) return;
    const point: [number, number] = [round(index * step), y(value)];
    if (index > 0 && values[index - 1] !== null) runs[runs.length - 1].push(point);
    else runs.push([point]);
  });
  const lines = runs.map(run => {
    if (run.length > 1) return run;
    const [x, level] = run[0];
    const from = Math.max(0, Math.min(x - step / 2, width - step));
    return [
      [round(from), level],
      [round(Math.min(width, from + step)), level]
    ] as [number, number][];
  });
  const draw = (points: [number, number][]) => `M${points.map(point => point.join(' ')).join('L')}`;
  return {
    line: lines.map(draw).join(''),
    area: lines.map(run => `${draw(run)}L${run[run.length - 1][0]} ${height}L${run[0][0]} ${height}Z`).join('')
  };
};
