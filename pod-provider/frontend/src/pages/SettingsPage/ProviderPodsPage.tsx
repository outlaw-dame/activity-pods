import React, { useMemo, useState } from 'react';
import { useLocaleState, useNotify, useTranslate } from 'react-admin';
import { useMutation, useQuery, useQueryClient } from 'react-query';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TableSortLabel,
  Typography
} from '@mui/material';
import PageHeader from '../../layout/PageHeader';
import SearchField from '../../layout/SearchField';
import SurfaceCard from '../../layout/SurfaceCard';
import { colors } from '../../config/tokens';
import { timeAgo } from '../../utils/timeAgo';
import { dashboardApi } from './dashboardApi';

type Pod = {
  webId: string;
  username?: string;
  email?: string;
  createdAt?: string;
  /** Set on the account itself, which this page can't change. */
  suspended?: boolean;
  /** Disabled from this page; null when the server couldn't tell. */
  disabled?: boolean | null;
  /** False for a provider's own Pod and for a group. */
  canDisable?: boolean;
  /** When the owner or one of their apps last used the Pod; null when nothing was recorded yet. */
  lastActiveAt?: string | null;
  openIncidents?: number;
};

type SortKey = 'status' | 'lastActiveAt' | 'username' | 'email' | 'createdAt' | 'openIncidents';

const COLUMNS: { key: SortKey; label: string }[] = [
  { key: 'status', label: 'pod_status' },
  { key: 'lastActiveAt', label: 'pod_last_activity' },
  { key: 'username', label: 'pod_name' },
  { key: 'email', label: 'pod_email' },
  { key: 'createdAt', label: 'pod_created' },
  { key: 'openIncidents', label: 'pod_incidents' }
];

const statusOf = (pod: Pod) => {
  if (pod.disabled) return 'pod_disabled';
  if (pod.disabled === null) return 'unavailable';
  return pod.suspended ? 'pod_suspended' : 'pod_active';
};

const DOT_COLORS = {
  pod_active: colors.success,
  pod_disabled: colors.danger,
  pod_suspended: colors.danger,
  unavailable: colors.dark50
};

const nameOf = (pod: Pod) => pod.username || pod.webId;

const sortValue = (pod: Pod, key: SortKey) => String((key === 'status' ? statusOf(pod) : pod[key]) ?? '');

export const ProviderPodsPage: React.FC = () => {
  const translate = useTranslate();
  const [locale] = useLocaleState();
  const [search, setSearch] = useState('');
  const [sort, setSort] = useState<{ key: SortKey; order: 'asc' | 'desc' }>({ key: 'createdAt', order: 'desc' });
  const { data, isLoading, error } = useQuery<{ data?: Pod[]; total?: number }, Error>(
    'providerPods',
    () => dashboardApi.listProviderPods(),
    { retry: false }
  );
  const notify = useNotify();
  const queryClient = useQueryClient();
  // The Pod stays set while the dialog closes, so its name doesn't vanish from the title.
  const [toDisable, setToDisable] = useState<Pod | null>(null);
  const [confirming, setConfirming] = useState(false);
  const change = useMutation<unknown, Error, { pod: Pod; disabled: boolean }>(
    ({ pod, disabled }) => dashboardApi.setProviderPodDisabled(pod.webId, disabled),
    {
      onSuccess: (_result, { pod, disabled }) =>
        notify(disabled ? 'app.dashboard.pod_now_disabled' : 'app.dashboard.pod_now_enabled', {
          type: 'success',
          messageArgs: { name: nameOf(pod) }
        }),
      onError: err => notify(err.message, { type: 'error' }),
      // Whatever came back, show what the server now says.
      onSettled: () => {
        setConfirming(false);
        return queryClient.invalidateQueries('providerPods');
      }
    }
  );

  const pods = useMemo(() => {
    const query = search.trim().toLowerCase();
    return (data?.data ?? [])
      .filter(pod => [pod.webId, pod.username, pod.email].some(value => (value ?? '').toLowerCase().includes(query)))
      .sort((a, b) => {
        const result = sortValue(a, sort.key).localeCompare(sortValue(b, sort.key), locale, { numeric: true });
        return sort.order === 'asc' ? result : -result;
      });
  }, [data, search, sort, locale]);

  const toggleSort = (key: SortKey) =>
    setSort(current => ({ key, order: current.key === key && current.order === 'asc' ? 'desc' : 'asc' }));

  let emptyMessage = null;
  if (!isLoading && !error && pods.length === 0) {
    emptyMessage = search ? translate('app.dashboard.no_results') : translate('app.dashboard.no_pods');
  }

  return (
    <>
      <PageHeader
        title={translate('app.dashboard.pod_management')}
        actions={<SearchField value={search} onChange={setSearch} />}
      />

      {error && (
        <Alert severity="error" sx={{ mb: 1 }}>
          {error.message || 'Failed to load pod directory'}
        </Alert>
      )}

      {isLoading && (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}>
          <CircularProgress />
        </Box>
      )}

      {emptyMessage && <Typography sx={{ py: 4, textAlign: 'center' }}>{emptyMessage}</Typography>}

      {data && (
        <Typography sx={{ px: 2, mb: 1, fontSize: 13, color: colors.muted }}>
          {translate('app.dashboard.total_pods')}: {data.total ?? data.data?.length ?? 0}
        </Typography>
      )}

      {pods.length > 0 && (
        <SurfaceCard sx={{ p: 0, pb: 4 }}>
          <TableContainer>
            <Table
              sx={{
                '& .MuiTableCell-root': { borderColor: colors.dark10, px: 1, whiteSpace: 'nowrap' },
                '& .MuiTableCell-root:first-of-type': { pl: 2 },
                '& .MuiTableCell-root:last-of-type': { pr: 2 },
                '& .MuiTableCell-head': { py: '7px', fontSize: 13, color: colors.muted },
                '& .MuiTableCell-body': { height: 43, py: 0, fontSize: 16, color: colors.text }
              }}
            >
              <TableHead>
                <TableRow>
                  {COLUMNS.map(({ key, label }) => (
                    <TableCell key={key} sortDirection={sort.key === key ? sort.order : false}>
                      <TableSortLabel
                        active={sort.key === key}
                        direction={sort.key === key ? sort.order : 'asc'}
                        onClick={() => toggleSort(key)}
                      >
                        {translate(`app.dashboard.${label}`)}
                      </TableSortLabel>
                    </TableCell>
                  ))}
                  <TableCell>{translate('app.dashboard.pod_actions')}</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {pods.map(pod => (
                  <TableRow key={pod.webId} hover>
                    <TableCell>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                        <Box
                          sx={{
                            width: 10,
                            height: 10,
                            borderRadius: '50%',
                            backgroundColor: DOT_COLORS[statusOf(pod)]
                          }}
                        />
                        {translate(`app.dashboard.${statusOf(pod)}`)}
                      </Box>
                    </TableCell>
                    <TableCell title={pod.lastActiveAt ? new Date(pod.lastActiveAt).toLocaleString(locale) : undefined}>
                      {timeAgo(pod.lastActiveAt, locale) ?? '—'}
                    </TableCell>
                    <TableCell>
                      <Typography
                        component="a"
                        href={pod.webId}
                        title={pod.webId}
                        target="_blank"
                        rel="noreferrer noopener"
                        sx={{
                          fontSize: 16,
                          fontWeight: 500,
                          color: colors.dark,
                          textDecoration: 'none',
                          '&:hover': { textDecoration: 'underline' }
                        }}
                      >
                        {nameOf(pod)}
                      </Typography>
                    </TableCell>
                    {/* Shortened, so a long address doesn't push Incidents and Actions out of view. */}
                    <TableCell title={pod.email} sx={{ maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                      {pod.email ?? '—'}
                    </TableCell>
                    <TableCell>{pod.createdAt ? new Date(pod.createdAt).toLocaleDateString(locale) : '—'}</TableCell>
                    <TableCell>
                      <Box
                        component="span"
                        sx={pod.openIncidents ? { fontWeight: 500, color: colors.dangerText } : undefined}
                      >
                        {pod.openIncidents ?? 0}
                      </Box>
                    </TableCell>
                    <TableCell>
                      {pod.disabled === true && (
                        <Button
                          size="small"
                          aria-label={translate('app.dashboard.pod_enable_named', { name: nameOf(pod) })}
                          disabled={change.isLoading}
                          onClick={() => change.mutate({ pod, disabled: false })}
                          sx={{ minHeight: 32, color: colors.successText }}
                        >
                          {translate('app.dashboard.pod_enable')}
                        </Button>
                      )}
                      {pod.disabled === false && pod.canDisable && (
                        <Button
                          size="small"
                          aria-label={translate('app.dashboard.pod_disable_named', { name: nameOf(pod) })}
                          disabled={change.isLoading}
                          onClick={() => {
                            setToDisable(pod);
                            setConfirming(true);
                          }}
                          sx={{ minHeight: 32, color: colors.dangerText }}
                        >
                          {translate('app.dashboard.pod_disable')}
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </SurfaceCard>
      )}

      <Dialog
        open={confirming}
        onClose={() => !change.isLoading && setConfirming(false)}
        aria-labelledby="disable-pod-title"
        aria-describedby="disable-pod-help"
        maxWidth="xs"
        fullWidth
      >
        <DialogTitle id="disable-pod-title">
          {translate('app.dashboard.pod_disable_title', { name: toDisable ? nameOf(toDisable) : '' })}
        </DialogTitle>
        <DialogContent>
          <DialogContentText id="disable-pod-help">{translate('app.dashboard.pod_disable_help')}</DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirming(false)} disabled={change.isLoading}>
            {translate('ra.action.cancel')}
          </Button>
          <Button
            variant="contained"
            color="error"
            disabled={change.isLoading}
            onClick={() => toDisable && change.mutate({ pod: toDisable, disabled: true })}
          >
            {translate('app.dashboard.pod_disable')}
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
};

export default ProviderPodsPage;
