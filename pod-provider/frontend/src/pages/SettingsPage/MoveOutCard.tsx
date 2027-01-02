/** Settings > Move an account: what someone needs to take their account to another server. */
import React, { useEffect, useState } from 'react';
import { useNotify, useTranslate } from 'react-admin';
import {
  Alert,
  Box,
  Button,
  Card,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  TextField,
  Typography
} from '@mui/material';
import { Download } from '@mui/icons-material';
import { downloadFile } from '../../utils';
import { dashboardApi } from './dashboardApi';
import { collectExport, EXPORT_TYPES } from './mastodonImport/export';
import type { ExportType } from './mastodonImport/export';

interface AtprotoIdentity {
  available: boolean;
  reason?: string;
  handle?: string | null;
  pdsEndpoint?: string | null;
}

interface Props {
  movedTo: string | null;
  onChange: () => Promise<void>;
}

const MoveOutCard = ({ movedTo, onChange }: Props) => {
  const translate = useTranslate();
  const notify = useNotify();
  const [target, setTarget] = useState('');
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [reading, setReading] = useState<{ type: ExportType; accounts: number } | null>(null);
  const [unnamed, setUnnamed] = useState<string[]>([]);
  const [identity, setIdentity] = useState<AtprotoIdentity | null>(null);

  useEffect(() => {
    // Without an answer there is nothing to say about Bluesky here; the rest of the card still works.
    dashboardApi.getAtprotoIdentityStatus().then(setIdentity, () => setIdentity(null));
  }, []);

  const act = async (step: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try {
      await step();
      notify(done, { type: 'success' });
    } catch (error: any) {
      notify(error?.message || String(error), { type: 'error' });
    } finally {
      // A move that takes long may have gone through although it was not answered.
      await onChange();
      setBusy(false);
    }
  };

  const move = () => {
    setAsking(false);
    act(() => dashboardApi.moveAccountTo(target.trim()), 'app.move_out.moved');
  };

  const download = async (type: ExportType) => {
    setReading({ type, accounts: 0 });
    setUnnamed([]);
    try {
      const file = await collectExport(type, dashboardApi.getMastodonExportPage, accounts =>
        setReading({ type, accounts })
      );
      downloadFile(new Blob([file.csv], { type: 'text/csv;charset=utf-8' }), file.name);
      setUnnamed(file.unnamed);
    } catch (error: any) {
      notify(error?.message || String(error), { type: 'error' });
    } finally {
      setReading(null);
    }
  };

  return (
    <Box mt={1}>
      <Card sx={{ padding: 2 }}>
        <Typography variant="h6" component="h2">
          {translate('app.move_out.title')}
        </Typography>
        <Typography variant="body1">{translate('app.move_out.intro')}</Typography>

        <Typography variant="subtitle2" component="h3" sx={{ mt: 2 }}>
          {translate('app.move_out.lists')}
        </Typography>
        <Typography variant="body2">{translate('app.move_out.lists_intro')}</Typography>
        <Box mt={1} display="flex" gap={1} flexWrap="wrap">
          {EXPORT_TYPES.map(type => (
            <Button
              key={type}
              variant="outlined"
              startIcon={<Download />}
              onClick={() => download(type)}
              disabled={reading !== null}
            >
              {translate(`app.move_out.list_${type}`)}
            </Button>
          ))}
        </Box>
        {reading && (
          <Typography variant="body2" color="text.secondary" role="status" sx={{ mt: 1 }}>
            {translate('app.move_out.reading', { count: reading.accounts })}
          </Typography>
        )}
        {unnamed.length > 0 && (
          <Alert severity="warning" sx={{ mt: 2, wordBreak: 'break-all' }}>
            {translate('app.move_out.unnamed')}
            {unnamed.map(uri => (
              <div key={uri}>{uri}</div>
            ))}
          </Alert>
        )}

        <Typography variant="subtitle2" component="h3" sx={{ mt: 3 }}>
          {translate('app.move_out.fediverse')}
        </Typography>
        {movedTo ? (
          <Box mt={1}>
            <Typography variant="body2">{translate('app.move_out.cancel_intro')}</Typography>
            <Button
              variant="outlined"
              disabled={busy}
              onClick={() => act(dashboardApi.cancelAccountMove, 'app.move_out.cancelled')}
              sx={{ mt: 1 }}
            >
              {translate('app.move_out.cancel')}
            </Button>
          </Box>
        ) : (
          <>
            <Typography variant="body2">{translate('app.move_out.fediverse_intro')}</Typography>
            <Box mt={2} display="flex" gap={1} alignItems="flex-start" flexWrap="wrap">
              <TextField
                size="small"
                label={translate('app.move_out.new_account')}
                value={target}
                onChange={event => setTarget(event.target.value)}
                sx={{ flex: 1, minWidth: 260 }}
                disabled={busy}
              />
              <Button
                variant="contained"
                onClick={() => setAsking(true)}
                disabled={busy || target.trim().length === 0}
                sx={{ mt: '10px' }}
              >
                {translate('app.move_out.move')}
              </Button>
            </Box>
          </>
        )}

        {identity?.available && identity.pdsEndpoint && (
          <>
            <Typography variant="subtitle2" component="h3" sx={{ mt: 3 }}>
              {translate('app.move_out.atproto')}
            </Typography>
            <Typography variant="body2" sx={{ wordBreak: 'break-word' }}>
              {translate('app.move_out.atproto_intro', {
                server: identity.pdsEndpoint,
                handle: identity.handle ?? ''
              })}
            </Typography>
          </>
        )}
        {identity?.reason === 'turned-off' && (
          <Alert severity="info" sx={{ mt: 3 }}>
            {translate('app.move_out.atproto_left')}
          </Alert>
        )}
      </Card>

      <Dialog open={asking} onClose={() => setAsking(false)}>
        <DialogTitle>{translate('app.move_out.ask_title', { target: target.trim() })}</DialogTitle>
        <DialogContent>
          <DialogContentText>{translate('app.move_out.ask')}</DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setAsking(false)}>{translate('ra.action.cancel')}</Button>
          <Button variant="contained" onClick={move}>
            {translate('app.move_out.move')}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default MoveOutCard;
