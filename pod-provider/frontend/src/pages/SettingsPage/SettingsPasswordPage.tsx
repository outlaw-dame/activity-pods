import React, { useCallback, useEffect, useState } from 'react';
import { useCheckAuthenticated, PasswordStrengthIndicator, validatePasswordStrength } from '@semapps/auth-provider';
import {
  required,
  useAuthProvider,
  useLocaleState,
  useLogout,
  useNotify,
  useTranslate,
  SimpleForm,
  TextInput
} from 'react-admin';
import type { Validator } from 'react-admin';
import type { FieldValues } from 'react-hook-form';
import {
  Box,
  Button,
  Card,
  Chip,
  CircularProgress,
  Divider,
  List,
  ListItem,
  ListItemText,
  Typography
} from '@mui/material';
import scorer from '../../config/scorer';
import { deletePasskey, listPasskeys, registerPasskey } from '../../utils/passkeys';
import { SIGNED_OUT_NOTICE_KEY } from '../../utils/signedOutNotice';
import useSharedSignIn from '../../hooks/useSharedSignIn';
import AppPasswordsCard from './AppPasswordsCard';
import SharedSignInNote from './SharedSignInNote';

/** A passkey as the account lists it. */
interface PasskeySummary {
  credentialId: string;
  deviceType?: string;
  backedUp?: boolean;
  lastUsedAt?: string | null;
  createdAt?: string | null;
}

/** An Error from the passkey API, with the code the server answered with. */
type PasskeyError = Error & { code?: string };

const validateConfirmNewPassword: Validator[] = [
  (value: unknown, { newPassword, confirmNewPassword }: { newPassword?: string; confirmNewPassword?: string }) => {
    if (!newPassword) return;
    if (newPassword !== confirmNewPassword) {
      return 'app.validation.confirmNewPassword';
    }
  }
];

const SettingsPasswordPage = () => {
  const translate = useTranslate();
  const [locale] = useLocaleState();
  const notify = useNotify();
  const { identity } = useCheckAuthenticated(undefined);
  const authProvider = useAuthProvider();
  const shared = useSharedSignIn();
  const logout = useLogout();

  const [newPassword, setNewPassword] = React.useState('');
  const [passkeys, setPasskeys] = useState<PasskeySummary[]>([]);
  const [passkeysLoading, setPasskeysLoading] = useState(true);
  const [passkeyBusy, setPasskeyBusy] = useState(false);

  const formatTimestamp = (value: string | null | undefined) => {
    if (!value) return null;
    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime())) return null;
    return parsed.toLocaleString(locale);
  };

  const loadPasskeys = useCallback(async () => {
    const token = localStorage.getItem('token');
    if (!token) {
      setPasskeys([]);
      setPasskeysLoading(false);
      return;
    }

    setPasskeysLoading(true);
    try {
      const data = await listPasskeys(token);
      setPasskeys(Array.isArray(data) ? data : []);
    } catch (error) {
      notify((error as Error).message || translate('app.passkey.load_failed'), { type: 'error' });
    } finally {
      setPasskeysLoading(false);
    }
  }, [notify, translate]);

  useEffect(() => {
    loadPasskeys();
  }, [loadPasskeys]);

  const onSubmit = useCallback(
    async (params: FieldValues) => {
      try {
        await authProvider.updateAccountSettings({ ...params });
        if (params.newPassword) {
          // The server ends every sign-in when the password changes, this one included.
          try {
            window.sessionStorage.setItem(SIGNED_OUT_NOTICE_KEY, 'password_changed');
          } catch (_error) {
            // Without storage the log-in form just opens without the note.
          }
          await logout();
          return;
        }
        // The second argument is meant as notify's options; a bare 'success' string sets no type (the toast shows as info).
        notify('auth.message.account_settings_updated', { type: 'success' });
      } catch (error) {
        notify((error as Error).message, { type: 'error' });
      }
    },
    [authProvider, logout, notify]
  );

  // Adding or removing a passkey needs a sign-in from the last 10 minutes. Sign out and come back here after.
  const signInAgainForPasskeys = useCallback(async () => {
    try {
      window.sessionStorage.setItem(SIGNED_OUT_NOTICE_KEY, 'passkey_reauth');
    } catch (_error) {
      // Without storage the log-in form just opens without the note.
    }
    await logout({}, `/login?redirect=${encodeURIComponent('/settings/password')}`);
  }, [logout]);

  const handleRegisterPasskey = async () => {
    const token = localStorage.getItem('token');
    if (!token) {
      notify(translate('app.passkey.sign_in_before_adding'), { type: 'error' });
      return;
    }

    setPasskeyBusy(true);
    try {
      await registerPasskey(token);
      notify(translate('app.passkey.saved'), { type: 'success' });
      await loadPasskeys();
    } catch (error) {
      if ((error as PasskeyError).code === 'PASSKEY_REAUTH_REQUIRED') {
        await signInAgainForPasskeys();
        return;
      }
      notify((error as Error).message || translate('app.passkey.add_failed'), { type: 'error' });
    } finally {
      setPasskeyBusy(false);
    }
  };

  const handleDeletePasskey = async (credentialId: string) => {
    const token = localStorage.getItem('token');
    if (!token) {
      notify(translate('app.passkey.sign_in_before_removing'), { type: 'error' });
      return;
    }

    setPasskeyBusy(true);
    try {
      await deletePasskey(token, credentialId);
      notify(translate('app.passkey.removed'), { type: 'success' });
      await loadPasskeys();
    } catch (error) {
      if ((error as PasskeyError).code === 'PASSKEY_REAUTH_REQUIRED') {
        await signInAgainForPasskeys();
        return;
      }
      notify((error as Error).message || translate('app.passkey.remove_failed'), { type: 'error' });
    } finally {
      setPasskeyBusy(false);
    }
  };

  if (!identity?.id) return null;

  return (
    <>
      <Typography variant="h2" component="h1" noWrap sx={{ mt: 2 }}>
        {translate('app.page.settings_password')}
      </Typography>
      {shared && <SharedSignInNote />}
      <Box mt={1} sx={shared ? { display: 'none' } : undefined}>
        <Card>
          <SimpleForm onSubmit={onSubmit}>
            <TextInput
              label={translate('app.input.current_password')}
              source="currentPassword"
              type="password"
              validate={required()}
              fullWidth
            />

            <Typography variant="body2" style={{ marginBottom: 3 }}>
              {translate('app.validation.password_strength')}:{' '}
            </Typography>
            <PasswordStrengthIndicator scorer={scorer} password={newPassword} sx={{ width: '100%' }} />
            <TextInput
              label={translate('app.input.new_password')}
              source="newPassword"
              type="password"
              value={newPassword}
              onChange={e => setNewPassword(e.target.value)}
              validate={[validatePasswordStrength(scorer)]}
              fullWidth
            />

            <TextInput
              label={translate('app.input.confirm_new_password')}
              source="confirmNewPassword"
              type="password"
              validate={validateConfirmNewPassword}
              fullWidth
            />
          </SimpleForm>
        </Card>
      </Box>
      <Box mt={2}>
        <Card sx={{ p: 3 }}>
          <Typography variant="h6" sx={{ mb: 1 }}>
            {translate('app.passkey.title')}
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
            {translate('app.passkey.description')}
          </Typography>
          <Button variant="contained" onClick={handleRegisterPasskey} disabled={passkeyBusy}>
            {passkeyBusy ? translate('app.passkey.waiting') : translate('app.passkey.add')}
          </Button>
          <Divider sx={{ my: 3 }} />
          {passkeysLoading ? (
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
              <CircularProgress size={18} />
              <Typography variant="body2">{translate('app.passkey.loading')}</Typography>
            </Box>
          ) : passkeys.length === 0 ? (
            <Typography variant="body2" color="text.secondary">
              {translate('app.passkey.none')}
            </Typography>
          ) : (
            <List disablePadding>
              {passkeys.map(passkey => (
                <ListItem
                  key={passkey.credentialId}
                  divider
                  secondaryAction={
                    <Button
                      color="error"
                      onClick={() => handleDeletePasskey(passkey.credentialId)}
                      disabled={passkeyBusy}
                    >
                      {translate('app.passkey.remove')}
                    </Button>
                  }
                  sx={{ px: 0 }}
                >
                  <ListItemText
                    primary={
                      passkey.deviceType === 'multiDevice'
                        ? translate('app.passkey.synced')
                        : translate('app.passkey.device_bound')
                    }
                    secondary={
                      <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1, mt: 0.5 }}>
                        <Chip
                          size="small"
                          label={
                            passkey.backedUp
                              ? translate('app.passkey.backed_up')
                              : translate('app.passkey.not_backed_up')
                          }
                        />
                        <Chip
                          size="small"
                          label={
                            formatTimestamp(passkey.lastUsedAt)
                              ? translate('app.passkey.last_used', { date: formatTimestamp(passkey.lastUsedAt) })
                              : translate('app.passkey.never_used')
                          }
                        />
                        <Chip
                          size="small"
                          label={
                            formatTimestamp(passkey.createdAt)
                              ? translate('app.passkey.created', { date: formatTimestamp(passkey.createdAt) })
                              : translate('app.passkey.created_unknown')
                          }
                        />
                      </Box>
                    }
                  />
                </ListItem>
              ))}
            </List>
          )}
        </Card>
      </Box>
      <Box mt={2}>
        <AppPasswordsCard onReauthRequired={signInAgainForPasskeys} />
      </Box>
    </>
  );
};

export default SettingsPasswordPage;
