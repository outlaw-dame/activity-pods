import React, { useId } from 'react';
import type { ReactNode } from 'react';
import { useLocale, useTranslate } from 'react-admin';
import { useQuery } from 'react-query';
import { Alert, Box, Skeleton, Typography } from '@mui/material';
import SurfaceCard from '../../layout/SurfaceCard';
import { colors } from '../../config/tokens';
import { dashboardApi } from './dashboardApi';
import { chartPaths, formatBytes, formatShare, sumOfDays } from '../../utils/providerUsage';
import type { History, PodUsage, UsageOfSource } from '../../utils/providerUsage';
import { timeAgo } from '../../utils/timeAgo';

const PURPLE = { chart: colors.chartPurple, line: colors.chartPurpleLine, text: colors.chartPurpleText };
const BLUE = { chart: colors.chartBlue, line: colors.chartBlueLine, text: colors.chartBlueText };
type ChartColor = typeof PURPLE;

const WIDTH = 100;

interface ChartProps {
  values: History;
  max: number;
  color: ChartColor;
  height: number;
}

/** The line over a fading area, stretched to its box. */
const Curve = ({ values, max, color, height }: ChartProps) => {
  const gradient = `usage-${useId().replace(/:/g, '')}`;
  const { line, area } = chartPaths(values, max, WIDTH, height);
  return (
    <svg
      viewBox={`0 0 ${WIDTH} ${height}`}
      width="100%"
      height={height}
      preserveAspectRatio="none"
      aria-hidden
      style={{ display: 'block', overflow: 'visible' }}
    >
      <linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stopColor={color.chart} stopOpacity={0.4} />
        <stop offset="1" stopColor={color.chart} stopOpacity={0} />
      </linearGradient>
      <path d={area} fill={`url(#${gradient})`} />
      <path
        d={line}
        fill="none"
        stroke={color.chart}
        strokeWidth={2}
        strokeLinecap="round"
        strokeLinejoin="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
};

const scaleSx = { fontSize: 11, fontWeight: 500, lineHeight: 1.2 };
const CHART_HEIGHT = 72;

interface UsageChartProps extends Omit<ChartProps, 'height'> {
  /** The levels with a line across, from 0 to 1 of `max`. */
  levels: { at: number; label: string }[];
  from: string;
}

const UsageChart = ({ levels, from, color, ...curve }: UsageChartProps) => {
  const translate = useTranslate();
  return (
    <Box aria-hidden sx={{ mt: 1.5, color: color.text }}>
      <Box sx={{ position: 'relative' }}>
        <Curve {...curve} color={color} height={CHART_HEIGHT} />
        {levels.map(({ at, label }) => (
          <Box
            key={label}
            sx={{
              position: 'absolute',
              left: 0,
              right: 0,
              top: (1 - at) * CHART_HEIGHT,
              borderTop: `1px solid ${color.line}`
            }}
          >
            <Typography component="span" sx={{ ...scaleSx, display: 'block', mt: '1px' }}>
              {label}
            </Typography>
          </Box>
        ))}
      </Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', mt: 0.5 }}>
        <Typography component="span" sx={scaleSx}>
          {from}
        </Typography>
        <Typography component="span" sx={scaleSx}>
          {translate('app.dashboard.usage.now')}
        </Typography>
      </Box>
    </Box>
  );
};

interface PodRowsProps {
  title?: string;
  pods: PodUsage[];
  color: ChartColor;
  /** What is no single Pod's, below them; a line of nothing is left out. */
  others?: { name: string; bytes: number }[];
}

/** The Pods that use the most, each with its own small curve. */
const PodRows = ({ title, pods, color, others = [] }: PodRowsProps) => {
  const translate = useTranslate();
  const locale = useLocale();
  const row = (key: string, name: string, bytes: number, history?: History) => (
    <Box key={key} component="li" sx={{ display: 'flex', alignItems: 'center', gap: 1, fontSize: 16, fontWeight: 500 }}>
      <Box
        component="span"
        sx={{ flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
      >
        {name}
      </Box>
      <Box component="span" sx={{ color: history ? color.text : colors.muted, whiteSpace: 'nowrap' }}>
        {formatBytes(bytes, locale)}
      </Box>
      <Box component="span" sx={{ width: 26, flexShrink: 0 }}>
        {history && (
          <Curve values={history} max={Math.max(...history.map(value => value ?? 0))} color={color} height={16} />
        )}
      </Box>
    </Box>
  );
  return (
    <Box
      component="ul"
      sx={{
        listStyle: 'none',
        m: 0,
        mt: 2,
        mx: -2,
        p: 2,
        pb: 0,
        display: 'grid',
        gap: 0.75,
        borderTop: `1px solid ${colors.dark10}`
      }}
    >
      {title && (
        <Typography component="li" sx={{ fontSize: 13, color: colors.muted }}>
          {title}
        </Typography>
      )}
      {pods.length === 0 && (
        <Typography component="li" sx={{ fontSize: 13, color: colors.muted }}>
          {translate('app.dashboard.usage.no_pods')}
        </Typography>
      )}
      {pods.map(pod => row(pod.webId, pod.name, pod.bytes, pod.history))}
      {others.filter(({ bytes }) => bytes > 0).map(({ name, bytes }) => row(`other:${name}`, name, bytes))}
    </Box>
  );
};

interface SourcesProps {
  /** What the columns are about, when there is more than one. */
  columns?: string[];
  rows: { name: string; values: number[] | null }[];
}

/** Where the total comes from, a line for each part. */
const Sources = ({ columns, rows }: SourcesProps) => {
  const translate = useTranslate();
  const locale = useLocale();
  const cell = { p: 0, pt: 0.75, textAlign: 'right', fontWeight: 500, whiteSpace: 'nowrap', pl: 1.5 };
  return (
    <Box
      component="table"
      sx={{ width: '100%', mt: 1.5, borderCollapse: 'collapse', fontSize: 14, color: colors.dark }}
    >
      {columns && (
        <thead>
          <tr>
            <td />
            {columns.map(column => (
              <Box key={column} component="th" scope="col" sx={{ ...cell, fontSize: 13, color: colors.muted }}>
                {column}
              </Box>
            ))}
          </tr>
        </thead>
      )}
      <tbody>
        {rows.map(({ name, values }) => (
          <tr key={name}>
            <Box component="th" scope="row" sx={{ ...cell, pl: 0, textAlign: 'left', whiteSpace: 'normal' }}>
              {name}
            </Box>
            {values ? (
              values.map((value, index) => (
                <Box key={columns?.[index] ?? index} component="td" sx={cell}>
                  {formatBytes(value, locale)}
                </Box>
              ))
            ) : (
              <Box component="td" colSpan={columns?.length} sx={{ ...cell, color: colors.muted }}>
                {translate('app.dashboard.usage.not_counted')}
              </Box>
            )}
          </tr>
        ))}
      </tbody>
    </Box>
  );
};

interface UsageCardProps {
  title: string;
  isLoading: boolean;
  value?: string;
  aside?: string;
  detail?: string;
  scope: string;
  children?: ReactNode;
}

const UsageCard = ({ title, isLoading, value, aside, detail, scope, children }: UsageCardProps) => {
  const translate = useTranslate();
  return (
    <SurfaceCard component="section" sx={{ minWidth: 0 }}>
      <Typography component="h2" sx={{ fontSize: 20, fontWeight: 500, lineHeight: 1.2, color: colors.dark75 }}>
        {title}
      </Typography>
      <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'baseline', columnGap: 0.75 }}>
        {isLoading ? (
          <Skeleton width={120} sx={{ fontSize: 32 }} />
        ) : (
          <Typography sx={{ fontSize: 32, fontWeight: 500, lineHeight: 1.2, color: colors.dark }}>
            {value ?? '—'}
          </Typography>
        )}
        {aside && <Typography sx={{ fontSize: 20, fontWeight: 500, color: colors.text }}>{aside}</Typography>}
      </Box>
      {!isLoading && (
        <Typography sx={{ fontSize: 13, lineHeight: 1.4, color: colors.muted }}>
          {detail ?? translate('app.dashboard.usage.not_measured')}
        </Typography>
      )}
      {children}
      <Typography sx={{ mt: 1.5, fontSize: 13, lineHeight: 1.4, color: colors.muted }}>{scope}</Typography>
    </SurfaceCard>
  );
};

/** How much data the Pods moved in the last day and month, and the disk they take, with the Pods that use the most. */
const UsageCards = () => {
  const translate = useTranslate();
  const locale = useLocale();
  // The server writes its counts every 30 seconds; a page left open follows them.
  const { data, isLoading, isError } = useQuery('providerUsage', () => dashboardApi.getProviderUsage(), {
    retry: false,
    refetchInterval: 5 * 60_000
  });
  const t = (key: string, options?: Record<string, unknown>) => translate(`app.dashboard.usage.${key}`, options);
  const size = (bytes: number) => formatBytes(bytes, locale);

  if (isError) return <Alert severity="warning">{translate('app.dashboard.load_error')}</Alert>;
  const bandwidth = data?.bandwidth;
  const storage = data?.storage;

  const moved = (bandwidth?.hours ?? []).map(hour => hour && hour.sent + hour.received);
  // Half and all of the busiest hour or day.
  const levelsOf = (values: History) => {
    const most = Math.max(0, ...values.map(bytes => bytes ?? 0));
    return {
      max: most,
      levels: most > 0 ? [1, 0.5].map(at => ({ at, label: size(most * at) })) : []
    };
  };
  const dayAndMonth = (part?: UsageOfSource | null) => (part ? [part.day, part.month] : null);
  const sizeOf = (value: number | null) => (value === null ? null : [value]);
  const days = bandwidth?.days;
  const month = days && sumOfDays(days);
  const date = (at: string) =>
    new Intl.DateTimeFormat(locale, { day: 'numeric', month: 'short', timeZone: 'UTC' }).format(new Date(at));
  const sum = (part: 'sent' | 'received') =>
    (bandwidth?.hours ?? []).reduce((total, hour) => total + (hour ? hour[part] : 0), 0);

  return (
    <Box
      sx={{
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: 'repeat(2, 1fr)' },
        gap: '10px',
        alignItems: 'start'
      }}
    >
      <UsageCard
        title={t('bandwidth')}
        isLoading={isLoading}
        value={bandwidth ? size(bandwidth.total) : undefined}
        aside={bandwidth ? t('average', { size: size(bandwidth.averagePerHour) }) : undefined}
        detail={
          bandwidth ? t('bandwidth_detail', { sent: size(sum('sent')), received: size(sum('received')) }) : undefined
        }
        scope={t(bandwidth?.media ? 'bandwidth_scope_media' : 'bandwidth_scope')}
      >
        {bandwidth && (
          <>
            <UsageChart values={moved} color={PURPLE} from={t('hours_ago')} {...levelsOf(moved)} />
            {days && month?.since && (
              <>
                <Typography sx={{ mt: 2, fontSize: 16, fontWeight: 500, color: colors.dark75 }}>
                  {days[0]
                    ? t('days_total', { size: size(month.bytes) })
                    : t('since_total', { size: size(month.bytes), date: date(month.since) })}
                </Typography>
                <UsageChart
                  values={days.map(day => day && day.sent + day.received)}
                  color={PURPLE}
                  from={t('days_ago')}
                  {...levelsOf(days.map(day => day && day.sent + day.received))}
                />
              </>
            )}
            {bandwidth.sources && (
              <Sources
                columns={[t('column_day'), t('column_month')]}
                rows={[
                  { name: t('source_pods'), values: dayAndMonth(bandwidth.sources.pods) },
                  { name: t('source_federation'), values: dayAndMonth(bandwidth.sources.federation) },
                  { name: t('source_cdn'), values: dayAndMonth(bandwidth.sources.cdn) }
                ]}
              />
            )}
            <PodRows
              title={t('top_pods')}
              pods={bandwidth.pods}
              color={PURPLE}
              others={
                bandwidth.media
                  ? [
                      { name: t('media_remote'), bytes: bandwidth.media.remote },
                      { name: t('media_other'), bytes: bandwidth.media.other }
                    ]
                  : undefined
              }
            />
          </>
        )}
      </UsageCard>

      <UsageCard
        title={t('storage')}
        isLoading={isLoading}
        value={storage ? size(storage.bytes) : undefined}
        detail={
          storage
            ? t('storage_detail', {
                percent: formatShare(storage.used, storage.total, locale),
                total: size(storage.total),
                ago: timeAgo(storage.measuredAt, locale) ?? ''
              })
            : undefined
        }
        scope={t(storage && !storage.repositories ? 'storage_scope_uploads' : 'storage_scope')}
      >
        {storage && (
          <>
            <UsageChart
              values={storage.days.map(day => day && day.bytes)}
              color={BLUE}
              from={t('days_ago')}
              {...levelsOf(storage.days.map(day => day && day.bytes))}
            />
            <Sources
              rows={[
                {
                  name: t(storage.repositories ? 'source_files' : 'source_uploads'),
                  values: [storage.sources.files]
                },
                { name: t('source_database'), values: sizeOf(storage.sources.database) },
                { name: t('source_media'), values: sizeOf(storage.sources.media) }
              ]}
            />
            <PodRows
              title={t('largest_pods')}
              pods={storage.pods}
              color={BLUE}
              others={[{ name: t('everything_else'), bytes: storage.other }]}
            />
          </>
        )}
      </UsageCard>
    </Box>
  );
};

export default UsageCards;
