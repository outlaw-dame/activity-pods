import React, { useCallback, useState } from 'react';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { useTranslate } from 'react-admin';
import {
  Alert,
  Box,
  Button,
  Card,
  FormControl,
  InputLabel,
  LinearProgress,
  List,
  ListItem,
  ListItemText,
  MenuItem,
  Select,
  Typography
} from '@mui/material';
import FileUploadIcon from '@mui/icons-material/FileUpload';
import Header from '../../common/Header';
import { dashboardApi } from './dashboardApi';
import { MAX_IMPORT_ROWS, splitMastodonCsv } from './mastodonImport/chunks';

type ImportType = 'following' | 'blocks' | 'mutes' | 'domain_blocks';

type RowResult = { line: number; value?: string; status: string; reason?: string };

const IMPORT_TYPES: ImportType[] = ['following', 'blocks', 'mutes', 'domain_blocks'];
const PROBLEM_STATUSES = new Set(['failed', 'invalid', 'skipped']);
const MAX_PROBLEMS_SHOWN = 200;

const MastodonImportPage = () => {
  useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const [type, setType] = useState<ImportType>('following');
  const [file, setFile] = useState<File | null>(null);
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [counts, setCounts] = useState<Record<string, number> | null>(null);
  const [problems, setProblems] = useState<RowResult[]>([]);
  const [truncated, setTruncated] = useState(false);
  const [domainBlocksNotEnforced, setDomainBlocksNotEnforced] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runImport = useCallback(async () => {
    if (!file) return;
    setRunning(true);
    setError(null);
    setCounts(null);
    setProblems([]);
    setDomainBlocksNotEnforced(false);

    try {
      const { chunks, totalRows, truncated: wasTruncated } = splitMastodonCsv(await file.text());
      setTruncated(wasTruncated);
      const total = Math.min(totalRows, MAX_IMPORT_ROWS);
      const totals: Record<string, number> = {};
      const issues: RowResult[] = [];
      let done = 0;
      setProgress({ done, total });

      // Sequential requests: the backend already parallelises lookups within a chunk.
      for (const chunk of chunks) {
        const result = await dashboardApi.importMastodonCsv(type, chunk.csv);
        // Imported domain blocks only reject activities when the server enforces trust sources.
        if (result.domainBlocksEnforced === false) setDomainBlocksNotEnforced(true);
        for (const [status, count] of Object.entries(result.counts || {})) {
          totals[status] = (totals[status] || 0) + Number(count);
        }
        for (const row of (result.rows || []) as RowResult[]) {
          if (PROBLEM_STATUSES.has(row.status)) issues.push({ ...row, line: row.line + chunk.lineOffset });
        }
        done += chunk.rows;
        setProgress({ done, total });
        setCounts({ ...totals });
        setProblems([...issues]);
      }
    } catch (e: any) {
      setError(e?.message || String(e));
    } finally {
      setRunning(false);
    }
  }, [file, type]);

  return (
    <>
      <Header title="app.titles.settings" />
      <Typography variant="h2" component="h1" noWrap sx={{ mt: 2 }}>
        {translate('app.mastodon_import.title')}
      </Typography>
      <Box mt={1}>
        <Card sx={{ padding: 2 }}>
          <Typography variant="body1">{translate('app.mastodon_import.intro', { max: MAX_IMPORT_ROWS })}</Typography>

          <Box mt={2} display="flex" gap={2} alignItems="center" flexWrap="wrap">
            <FormControl size="small" sx={{ minWidth: 280 }}>
              <InputLabel id="mastodon-import-type">{translate('app.mastodon_import.type')}</InputLabel>
              <Select
                labelId="mastodon-import-type"
                label={translate('app.mastodon_import.type')}
                value={type}
                onChange={event => setType(event.target.value as ImportType)}
                disabled={running}
              >
                {IMPORT_TYPES.map(value => (
                  <MenuItem key={value} value={value}>
                    {translate(`app.mastodon_import.type_${value}`)}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>

            <Button variant="outlined" component="label" startIcon={<FileUploadIcon />} disabled={running}>
              {file ? file.name : translate('app.mastodon_import.choose_file')}
              <input
                hidden
                type="file"
                accept=".csv,text/csv,text/plain"
                onChange={event => setFile(event.target.files?.[0] || null)}
              />
            </Button>

            <Button variant="contained" onClick={runImport} disabled={running || !file}>
              {translate('app.mastodon_import.start')}
            </Button>
          </Box>

          {progress && (
            <Box mt={2}>
              <LinearProgress
                variant="determinate"
                value={progress.total > 0 ? (progress.done / progress.total) * 100 : 100}
              />
              <Typography variant="body2" sx={{ mt: 1 }}>
                {translate('app.mastodon_import.progress', progress)}
              </Typography>
            </Box>
          )}

          {truncated && (
            <Alert severity="warning" sx={{ mt: 2 }}>
              {translate('app.mastodon_import.truncated', { max: MAX_IMPORT_ROWS })}
            </Alert>
          )}

          {domainBlocksNotEnforced && (
            <Alert severity="info" sx={{ mt: 2 }}>
              {translate('app.mastodon_import.domain_blocks_not_enforced')}
            </Alert>
          )}

          {error && (
            <Alert severity="error" sx={{ mt: 2 }}>
              {translate('app.mastodon_import.failed', { error })}
            </Alert>
          )}

          {counts && (
            <Box mt={2}>
              <Typography variant="subtitle2">{translate('app.mastodon_import.summary')}</Typography>
              <List dense>
                {Object.entries(counts).map(([status, count]) => (
                  <ListItem key={status}>
                    <ListItemText
                      primary={`${translate(`app.mastodon_import.status_${status}`, { _: status })}: ${count}`}
                    />
                  </ListItem>
                ))}
              </List>
            </Box>
          )}

          {problems.length > 0 && (
            <Box mt={1}>
              <Typography variant="subtitle2">{translate('app.mastodon_import.problems')}</Typography>
              <List dense>
                {problems.slice(0, MAX_PROBLEMS_SHOWN).map(row => (
                  <ListItem key={`${row.line}-${row.status}`}>
                    <ListItemText
                      primary={`#${row.line} ${row.value || ''}`}
                      secondary={`${translate(`app.mastodon_import.status_${row.status}`, { _: row.status })}${
                        row.reason
                          ? ` — ${translate(`app.mastodon_import.reason_${row.reason}`, { _: row.reason })}`
                          : ''
                      }`}
                    />
                  </ListItem>
                ))}
              </List>
            </Box>
          )}
        </Card>
      </Box>
    </>
  );
};

export default MastodonImportPage;
