import React, { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { useLocaleState, useNotify, useTranslate } from 'react-admin';
import {
  Alert,
  Box,
  Button,
  Card,
  CircularProgress,
  Divider,
  List,
  ListItem,
  ListItemText,
  TextField,
  Typography
} from '@mui/material';
import { createAppPassword, deleteAppPassword, listAppPasswords } from '../../utils/appPasswords';
import type { AppPasswordError, AppPasswordSummary, CreatedAppPassword } from '../../utils/appPasswords';

/**
 * App passwords for ATProto apps that ask for a password instead of offering "Sign in with" (OAuth).
 * onReauthRequired sends the person to sign in again when adding one needs a recent sign-in.
 */
interface AppPasswordsCardProps {
  onReauthRequired: () => void | Promise<void>;
}

const AppPasswordsCard = ({ onReauthRequired }: AppPasswordsCardProps) => {
  const translate = useTranslate();
  const [locale] = useLocaleState();
  const notify = useNotify();
  const [items, setItems] = useState<AppPasswordSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState('');
  const [created, setCreated] = useState<CreatedAppPassword | null>(null);

  const load = useCallback(async () => {
    const token = localStorage.getItem('token');
    if (!token) {
      setItems([]);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const data = await listAppPasswords(token);
      setItems(Array.isArray(data) ? data : []);
    } catch (error) {
      notify((error as Error).message, { type: 'error' });
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    load();
  }, [load]);

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    const token = localStorage.getItem('token');
    if (!token || !name.trim()) return;
    setBusy(true);
    try {
      const result = await createAppPassword(token, name.trim());
      setCreated(result);
      setName('');
      await load();
    } catch (error) {
      if ((error as AppPasswordError).code === 'APP_PASSWORD_REAUTH_REQUIRED') {
        await onReauthRequired();
        return;
      }
      notify((error as Error).message, { type: 'error' });
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    const token = localStorage.getItem('token');
    if (!token) return;
    setBusy(true);
    try {
      await deleteAppPassword(token, id);
      if (created?.id === id) setCreated(null);
      notify(translate('app.app_password.removed'), { type: 'success' });
      await load();
    } catch (error) {
      notify((error as Error).message, { type: 'error' });
    } finally {
      setBusy(false);
    }
  };

  const formatDate = (value: string) => {
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? '' : parsed.toLocaleString(locale);
  };

  return (
    <Card sx={{ p: 3 }}>
      <Typography variant="h6" sx={{ mb: 1 }}>
        {translate('app.app_password.title')}
      </Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        {translate('app.app_password.description')}
      </Typography>
      {created && (
        <Alert severity="success" sx={{ mb: 2 }} onClose={() => setCreated(null)}>
          <Typography variant="body2">
            {translate('app.app_password.created_notice', { name: created.name })}
          </Typography>
          <Typography variant="h6" component="p" sx={{ fontFamily: 'monospace', mt: 1, userSelect: 'all' }}>
            {created.password}
          </Typography>
        </Alert>
      )}
      <Box
        component="form"
        onSubmit={handleCreate}
        sx={{ display: 'flex', gap: 2, alignItems: 'center', flexWrap: 'wrap' }}
      >
        <TextField
          size="small"
          label={translate('app.app_password.app_name')}
          value={name}
          onChange={event => setName(event.target.value)}
          inputProps={{ maxLength: 64 }}
          disabled={busy}
        />
        <Button type="submit" variant="contained" disabled={busy || !name.trim()}>
          {translate('app.app_password.add')}
        </Button>
      </Box>
      <Divider sx={{ my: 3 }} />
      {loading ? (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
          <CircularProgress size={18} />
          <Typography variant="body2">{translate('app.app_password.loading')}</Typography>
        </Box>
      ) : items.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          {translate('app.app_password.none')}
        </Typography>
      ) : (
        <List disablePadding>
          {items.map(item => (
            <ListItem
              key={item.id}
              divider
              sx={{ px: 0 }}
              secondaryAction={
                <Button color="error" onClick={() => handleDelete(item.id)} disabled={busy}>
                  {translate('app.app_password.remove')}
                </Button>
              }
            >
              <ListItemText
                primary={item.name}
                secondary={translate('app.app_password.created', { date: formatDate(item.createdAt) })}
              />
            </ListItem>
          ))}
        </List>
      )}
    </Card>
  );
};

export default AppPasswordsCard;
