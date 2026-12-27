import React from 'react';
import type { ReactNode } from 'react';
import { useTranslate } from 'react-admin';
import { useQuery } from 'react-query';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { Alert, Box, List, Skeleton, Typography } from '@mui/material';
import { Link, useNavigate } from 'react-router-dom';
import ArrowForwardIosIcon from '@mui/icons-material/ArrowForwardIos';
import GavelIcon from '@mui/icons-material/Gavel';
import GroupIcon from '@mui/icons-material/Group';
import HistoryIcon from '@mui/icons-material/History';
import AnnouncementIcon from '@mui/icons-material/Announcement';
import MailIcon from '@mui/icons-material/Mail';
import PublicIcon from '@mui/icons-material/Public';
import SecurityIcon from '@mui/icons-material/Security';
import TuneIcon from '@mui/icons-material/Tune';
import Header from '../../common/Header';
import PageHeader from '../../layout/PageHeader';
import SurfaceCard from '../../layout/SurfaceCard';
import { colors } from '../../config/tokens';
import SettingsItem from './SettingsItem';
import UsageCards from './UsageCards';
import { dashboardApi } from './dashboardApi';
import { federationSummary, healthSummary } from '../../utils/providerStatus';
import type { ProviderStatus, StatusRow } from '../../utils/providerStatus';

const CONFIGURATION_ITEMS = [
  { to: '/settings/provider/moderation', icon: <GavelIcon />, label: 'app.setting.provider_moderation' },
  { to: '/settings/provider/spam', icon: <SecurityIcon />, label: 'app.setting.provider_spam_protection' },
  { to: '/settings/trust-sources', icon: <PublicIcon />, label: 'app.setting.trust_sources' },
  { to: '/settings/provider/pods', icon: <GroupIcon />, label: 'app.setting.provider_pods' },
  { to: '/settings/provider/invitations', icon: <MailIcon />, label: 'app.setting.provider_invitations' },
  { to: '/settings/provider/announcements', icon: <AnnouncementIcon />, label: 'app.setting.provider_announcements' },
  { to: '/settings/provider/audit-log', icon: <HistoryIcon />, label: 'app.setting.provider_audit_log' },
  { to: '/settings/advanced', icon: <TuneIcon />, label: 'app.page.settings_advanced' }
];

const linkSx = {
  color: colors.dark,
  textDecoration: 'none',
  '&:hover': { borderColor: 'primary.main', color: colors.dark },
  '&:focus-visible': { outline: '2px solid', outlineColor: 'primary.main' }
};

/** The provider's counts, as GET provider/stats answers them. */
interface ProviderStats {
  /** activeThisMonth is null when the server could not read when the Pods were last used. */
  pods?: { total?: number; newThisWeek?: number; activeThisMonth?: number | null };
  announcements?: number;
  activeInvitations?: number;
}

/** The default moderation source, as GET provider/moderation/default-source answers it (under data). */
interface DefaultModerationSourceStatus {
  exists?: boolean;
  source?: string;
  immutable?: boolean;
}

interface StatCardProps {
  label: string;
  query: { isLoading: boolean };
  value?: ReactNode;
  delta?: number;
  color?: string;
  to?: string;
  children?: ReactNode;
}

const StatCard = ({ label, query, value, delta, color = colors.dark, to, children }: StatCardProps) => {
  const translate = useTranslate();
  return (
    <SurfaceCard {...(to ? { component: Link, to } : {})} sx={{ display: 'block', ...(to ? linkSx : {}) }}>
      <Typography sx={{ fontSize: 20, fontWeight: 500, lineHeight: 1.2, color: colors.dark75 }}>
        {translate(label)}
      </Typography>
      <Box sx={{ display: 'flex', alignItems: 'baseline', gap: 0.75 }}>
        {query.isLoading ? (
          <Skeleton width={64} sx={{ fontSize: 32 }} />
        ) : (
          <Typography sx={{ fontSize: 32, fontWeight: 500, lineHeight: 1.2, color }}>{value ?? '—'}</Typography>
        )}
        {delta !== undefined && delta > 0 && (
          <Typography
            title={translate('app.dashboard.new_this_week')}
            sx={{ fontSize: 20, fontWeight: 500, color: colors.successText }}
          >
            +{delta}
          </Typography>
        )}
      </Box>
      {children}
    </SurfaceCard>
  );
};

const TONES = { good: colors.successText, bad: colors.dangerText, neutral: colors.muted };

/** The parts behind a card's headline, one per line. */
const StatusRows = ({ rows }: { rows: StatusRow[] }) => {
  const translate = useTranslate();
  return (
    <Box component="dl" sx={{ m: 0, mt: 0.5, fontSize: 13, lineHeight: 1.6 }}>
      {rows.map(({ label, value, tone }) => (
        <Box key={label} sx={{ display: 'flex', justifyContent: 'space-between', gap: 1 }}>
          <Box component="dt" sx={{ color: colors.muted }}>
            {translate(label)}
          </Box>
          <Box component="dd" sx={{ m: 0, fontWeight: 500, color: TONES[tone] }}>
            {typeof value === 'number' ? value : translate(value)}
          </Box>
        </Box>
      ))}
    </Box>
  );
};

const SettingsProviderDashboardPage = () => {
  useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const navigate = useNavigate();

  const options = { retry: false };
  const statsQuery = useQuery('providerStats', () => dashboardApi.getProviderStats(), options);
  // Asked again every minute, so a page left open keeps telling the truth.
  const statusQuery = useQuery<ProviderStatus>('providerStatus', () => dashboardApi.getProviderStatus(), {
    ...options,
    refetchInterval: 60_000
  });
  const incidentsQuery = useQuery(
    'providerOpenIncidents',
    () => dashboardApi.listModerationCases({ status: 'open', limit: 1 }),
    options
  );
  const moderationQuery = useQuery(
    'providerDefaultModerationSource',
    () => dashboardApi.getProviderDefaultModerationSourceStatus(),
    options
  );

  const stats = statsQuery.data;
  const incidents = incidentsQuery.data?.total;
  const moderationSource = moderationQuery.data?.data;
  // A failed refresh keeps the last answer in data, which may no longer be true.
  const status = statusQuery.isError ? undefined : statusQuery.data;
  const health = status && healthSummary(status);
  const federation = status && federationSummary(status);
  const hasError = statsQuery.isError || statusQuery.isError || incidentsQuery.isError || moderationQuery.isError;

  let moderationStatus = 'app.dashboard.unavailable';
  if (moderationQuery.isSuccess) {
    moderationStatus = moderationSource?.exists ? 'app.dashboard.active' : 'app.dashboard.not_seeded';
  }

  return (
    <>
      <Header title="app.titles.settings" />
      <PageHeader title={translate('app.dashboard.overview')} />

      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
        {hasError && <Alert severity="warning">{translate('app.dashboard.load_error')}</Alert>}

        <Box
          sx={{
            display: 'grid',
            gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)', lg: 'repeat(4, 1fr)' },
            gap: 1
          }}
        >
          <StatCard
            label="app.dashboard.total_pods"
            query={statsQuery}
            value={stats?.pods?.total}
            delta={stats?.pods?.newThisWeek}
            to="/settings/provider/pods"
          />
          <StatCard
            label="app.dashboard.active_pods"
            query={statsQuery}
            value={stats?.pods?.activeThisMonth}
            to="/settings/provider/pods"
          >
            <Typography sx={{ fontSize: 13, lineHeight: 1.3, color: colors.muted }}>
              {translate('app.dashboard.active_pods_help')}
            </Typography>
          </StatCard>
          <StatCard
            label="app.dashboard.active_invites"
            query={statsQuery}
            value={stats?.activeInvitations}
            to="/settings/provider/invitations"
          />
          <StatCard
            label="app.dashboard.announcements"
            query={statsQuery}
            value={stats?.announcements}
            to="/settings/provider/announcements"
          />
        </Box>

        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' }, gap: '10px' }}>
          <StatCard
            label="app.dashboard.system_health"
            query={statusQuery}
            value={health && translate(health.headline)}
            color={health && TONES[health.tone]}
          >
            {health && <StatusRows rows={health.rows} />}
          </StatCard>
          <StatCard
            label="app.dashboard.federation_status"
            query={statusQuery}
            value={federation && translate(federation.headline)}
            color={federation && TONES[federation.tone]}
          >
            {federation && <StatusRows rows={federation.rows} />}
          </StatCard>
        </Box>

        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' }, gap: '10px' }}>
          <StatCard
            label="app.dashboard.moderation_service"
            query={moderationQuery}
            value={translate(moderationStatus)}
            color={moderationSource?.exists ? colors.successText : colors.dark}
          >
            {moderationSource?.source && (
              <Typography noWrap title={moderationSource.source} sx={{ fontSize: 13, color: colors.muted }}>
                {moderationSource.source}
              </Typography>
            )}
            {moderationSource && (
              <Typography sx={{ mt: 0.5, fontSize: 13, lineHeight: 1.3, color: colors.muted }}>
                {translate('app.dashboard.moderation_service_help')}{' '}
                {translate(moderationSource.immutable ? 'app.dashboard.immutable' : 'app.dashboard.editable')}
              </Typography>
            )}
          </StatCard>
          <StatCard
            label="app.dashboard.open_incidents"
            query={incidentsQuery}
            value={incidents}
            color={incidents > 0 ? colors.dangerText : colors.dark}
            to="/settings/provider/moderation"
          />
        </Box>

        <UsageCards />

        <Typography variant="h2" sx={{ mt: 2, px: 2, color: colors.dark75 }}>
          {translate('app.dashboard.system_configuration')}
        </Typography>
        <List disablePadding>
          {CONFIGURATION_ITEMS.map(({ to, icon, label }) => (
            <SettingsItem
              key={to}
              onClick={() => navigate(to)}
              icon={icon}
              label={label}
              actionIcon={<ArrowForwardIosIcon />}
            />
          ))}
        </List>
      </Box>
    </>
  );
};

export default SettingsProviderDashboardPage;
