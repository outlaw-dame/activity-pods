import React, { useCallback, useEffect, useState } from 'react';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { useNotify, useTranslate } from 'react-admin';
import {
  Alert,
  Box,
  Button,
  Card,
  CircularProgress,
  IconButton,
  List,
  ListItem,
  ListItemText,
  TextField,
  Typography
} from '@mui/material';
import DeleteIcon from '@mui/icons-material/Delete';
import Header from '../../common/Header';
import AtprotoMoveCard from './AtprotoMoveCard';
import MoveOutCard from './MoveOutCard';
import OldPostsCard from './OldPostsCard';
import { dashboardApi } from './dashboardApi';

type MoveStatus = {
  actorUri: string;
  aliases: string[];
  movedTo: string | null;
};

const AccountMovePage = () => {
  useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const notify = useNotify();
  const [status, setStatus] = useState<MoveStatus | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [alias, setAlias] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setStatus(await dashboardApi.getAccountMoveStatus());
      setLoadError(null);
    } catch (error: any) {
      setLoadError(error?.message || String(error));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const addAlias = useCallback(async () => {
    const value = alias.trim();
    if (!value) return;
    setBusy(true);
    try {
      const result = await dashboardApi.addAccountAlias(value);
      setStatus(current => (current ? { ...current, aliases: result.aliases } : current));
      setAlias('');
      notify('app.fediverse_move.alias_added', { type: 'success' });
    } catch (error: any) {
      notify(error?.message || String(error), { type: 'error' });
    } finally {
      setBusy(false);
    }
  }, [alias, notify]);

  const removeAlias = useCallback(
    async (value: string) => {
      setBusy(true);
      try {
        const result = await dashboardApi.removeAccountAlias(value);
        setStatus(current => (current ? { ...current, aliases: result.aliases } : current));
        notify('app.fediverse_move.alias_removed', { type: 'success' });
      } catch (error: any) {
        notify(error?.message || String(error), { type: 'error' });
      } finally {
        setBusy(false);
      }
    },
    [notify]
  );

  return (
    <>
      <Header title="app.titles.settings" />
      <Typography variant="h2" component="h1" noWrap sx={{ mt: 2 }}>
        {translate('app.fediverse_move.title')}
      </Typography>
      <AtprotoMoveCard />
      <Box mt={1}>
        <Card sx={{ padding: 2 }}>
          <Typography variant="h6" component="h2">
            {translate('app.fediverse_move.section')}
          </Typography>
          <Typography variant="body1">{translate('app.fediverse_move.intro')}</Typography>

          {loadError && (
            <Alert severity="error" sx={{ mt: 2 }}>
              {translate('app.fediverse_move.load_failed', { error: loadError })}
            </Alert>
          )}

          {status && (
            <>
              <Typography variant="subtitle2" sx={{ mt: 2 }}>
                {translate('app.fediverse_move.this_account')}
              </Typography>
              <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                {status.actorUri}
              </Typography>

              {status.movedTo && (
                <Alert severity="info" sx={{ mt: 2 }}>
                  {translate('app.fediverse_move.moved_to', { target: status.movedTo })}
                </Alert>
              )}

              <Typography variant="subtitle2" sx={{ mt: 2 }}>
                {translate('app.fediverse_move.aliases')}
              </Typography>
              {status.aliases.length === 0 ? (
                <Typography variant="body2" color="text.secondary">
                  {translate('app.fediverse_move.no_aliases')}
                </Typography>
              ) : (
                <List dense>
                  {status.aliases.map(item => (
                    <ListItem
                      key={item}
                      secondaryAction={
                        <IconButton
                          edge="end"
                          aria-label={translate('app.fediverse_move.remove_alias')}
                          onClick={() => removeAlias(item)}
                          disabled={busy}
                        >
                          <DeleteIcon />
                        </IconButton>
                      }
                    >
                      <ListItemText primary={item} primaryTypographyProps={{ sx: { wordBreak: 'break-all' } }} />
                    </ListItem>
                  ))}
                </List>
              )}

              <Box mt={2} display="flex" gap={1} alignItems="flex-start" flexWrap="wrap">
                <TextField
                  size="small"
                  label={translate('app.fediverse_move.alias_input')}
                  value={alias}
                  onChange={event => setAlias(event.target.value)}
                  onKeyDown={event => {
                    if (event.key === 'Enter') addAlias();
                  }}
                  sx={{ flex: 1, minWidth: 260 }}
                  disabled={busy}
                />
                <Button
                  variant="contained"
                  onClick={addAlias}
                  disabled={busy || alias.trim().length === 0}
                  sx={{ mt: '10px' }}
                  endIcon={busy && <CircularProgress size={16} />}
                >
                  {translate('app.fediverse_move.add_alias')}
                </Button>
              </Box>
            </>
          )}
        </Card>
      </Box>
      {status && <OldPostsCard accounts={status.aliases} />}
      {status && <MoveOutCard movedTo={status.movedTo} onChange={load} />}
    </>
  );
};

export default AccountMovePage;
