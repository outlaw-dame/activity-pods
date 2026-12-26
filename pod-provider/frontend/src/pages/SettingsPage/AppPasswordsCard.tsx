import React, { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { useNotify } from 'react-admin';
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
      notify('App password removed. Apps using it were signed out.', { type: 'success' });
      await load();
    } catch (error) {
      notify((error as Error).message, { type: 'error' });
    } finally {
      setBusy(false);
    }
  };

  const formatDate = (value: string) => {
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? '' : parsed.toLocaleString();
  };

  return (
    <Card sx={{ p: 3 }}>
      <Typography variant="h6" sx={{ mb: 1 }}>
        App passwords
      </Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Some Bluesky and ATProto apps ask for a password instead of offering to sign in through this site. Give each
        such app its own app password, never your real one. An app signed in with an app password cannot change your
        account or read your direct messages, and removing the app password signs the app out.
      </Typography>
      {created && (
        <Alert severity="success" sx={{ mb: 2 }} onClose={() => setCreated(null)}>
          <Typography variant="body2">
            App password for “{created.name}”. Copy it into the app now: it will not be shown again.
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
          label="App name"
          value={name}
          onChange={event => setName(event.target.value)}
          inputProps={{ maxLength: 64 }}
          disabled={busy}
        />
        <Button type="submit" variant="contained" disabled={busy || !name.trim()}>
          Add app password
        </Button>
      </Box>
      <Divider sx={{ my: 3 }} />
      {loading ? (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
          <CircularProgress size={18} />
          <Typography variant="body2">Loading app passwords…</Typography>
        </Box>
      ) : items.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          No app passwords yet.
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
                  Remove
                </Button>
              }
            >
              <ListItemText primary={item.name} secondary={`Created ${formatDate(item.createdAt)}`} />
            </ListItem>
          ))}
        </List>
      )}
    </Card>
  );
};

export default AppPasswordsCard;
