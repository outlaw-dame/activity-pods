import React, { useMemo, useState } from 'react';
import { useLocaleState, useTranslate } from 'react-admin';
import { useQuery } from 'react-query';
import {
  Alert,
  Box,
  CircularProgress,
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
import { dashboardApi } from './dashboardApi';

type Pod = {
  webId: string;
  username?: string;
  email?: string;
  createdAt?: string;
  suspended?: boolean;
};

type SortKey = 'username' | 'email' | 'createdAt' | 'suspended';

const COLUMNS: { key: SortKey; label: string }[] = [
  { key: 'suspended', label: 'Status' },
  { key: 'username', label: 'Name' },
  { key: 'email', label: 'Email' },
  { key: 'createdAt', label: 'Created' }
];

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

  const pods = useMemo(() => {
    const query = search.trim().toLowerCase();
    return (data?.data ?? [])
      .filter(pod => [pod.webId, pod.username, pod.email].some(value => (value ?? '').toLowerCase().includes(query)))
      .sort((a, b) => {
        const result = String(a[sort.key] ?? '').localeCompare(String(b[sort.key] ?? ''), locale, { numeric: true });
        return sort.order === 'asc' ? result : -result;
      });
  }, [data, search, sort, locale]);

  const toggleSort = (key: SortKey) =>
    setSort(current => ({ key, order: current.key === key && current.order === 'asc' ? 'desc' : 'asc' }));

  let emptyMessage = null;
  if (!isLoading && !error && pods.length === 0) {
    emptyMessage = search ? translate('app.dashboard.no_results') : 'No pods found.';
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
                        {label}
                      </TableSortLabel>
                    </TableCell>
                  ))}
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
                            backgroundColor: pod.suspended ? colors.danger : colors.success
                          }}
                        />
                        {pod.suspended ? 'Suspended' : 'Active'}
                      </Box>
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
                        {pod.username || pod.webId}
                      </Typography>
                    </TableCell>
                    <TableCell>{pod.email ?? '—'}</TableCell>
                    <TableCell>{pod.createdAt ? new Date(pod.createdAt).toLocaleDateString(locale) : '—'}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </SurfaceCard>
      )}
    </>
  );
};

export default ProviderPodsPage;
