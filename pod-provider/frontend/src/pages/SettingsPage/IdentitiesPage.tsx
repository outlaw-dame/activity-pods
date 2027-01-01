/**
 * Settings > Your identities: the Pods that open with one sign-in, and adding, bringing in and letting go of one.
 */
import React, { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { useLocaleState, useLogout, useTranslate } from 'react-admin';
import { Alert, Avatar, Box, Button, Card, CircularProgress, TextField, Typography } from '@mui/material';
import Header from '../../common/Header';
import {
  addIdentity,
  bringIdentity,
  hasMainSession,
  readIdentities,
  separateIdentity,
  switchTo
} from '../../utils/identities';
import type { Identities, Identity, IdentityError } from '../../utils/identities';
import { SIGNED_OUT_NOTICE_KEY } from '../../utils/signedOutNotice';

/** What the server refuses, by its own names for it. */
const REFUSALS: Record<string, string> = {
  IDENTITY_NAME_INVALID: 'name_invalid',
  IDENTITY_NAME_TAKEN: 'name_taken',
  IDENTITIES_FULL: 'full',
  IDENTITY_TAKEN: 'belongs',
  IDENTITY_NOT_PROVEN: 'not_proven',
  IDENTITY_EMAIL_INVALID: 'email_invalid',
  IDENTITY_EMAIL_TAKEN: 'email_taken',
  IDENTITY_PASSWORD_WEAK: 'password_weak',
  RATE_LIMITED: 'too_often'
};

type Form = { kind: 'add' } | { kind: 'bring' } | { kind: 'separate'; identity: Identity };

const IdentitiesPage = () => {
  const { identity: shown } = useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const logout = useLogout();
  const [locale] = useLocaleState();
  const [known, setKnown] = useState<Identities | null>(null);
  const [loading, setLoading] = useState(true);
  const [form, setForm] = useState<Form | null>(null);
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  const load = useCallback(async () => {
    setKnown(await readIdentities());
    setLoading(false);
  }, []);
  useEffect(() => {
    load();
  }, [load]);

  const show = (next: Form | null) => {
    setForm(next);
    setName('');
    setPassword('');
    setFailure(null);
    setDone(null);
  };

  const run = async (step: () => Promise<string | null>) => {
    setBusy(true);
    setFailure(null);
    setDone(null);
    try {
      const message = await step();
      if (message) {
        show(null);
        setDone(message);
        await load();
      }
    } catch (error) {
      const { type } = error as IdentityError;
      if (type === 'RECENT_SIGN_IN_REQUIRED') {
        try {
          window.sessionStorage.setItem(SIGNED_OUT_NOTICE_KEY, 'identities_reauth');
        } catch (_error) {
          // Without storage the log-in form just opens without the note.
        }
        await logout({}, `/login?redirect=${encodeURIComponent('/settings/identities')}`);
        return;
      }
      setFailure(translate(`app.identities.refused.${REFUSALS[type] ?? 'failed'}`));
    } finally {
      setBusy(false);
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!form) return;
    run(async () => {
      if (form.kind === 'add') {
        const added = await addIdentity(name, locale);
        return translate('app.identities.added', { name: added.username });
      }
      if (form.kind === 'bring') {
        const brought = await bringIdentity(name, password);
        return translate('app.identities.brought', { name: brought.username });
      }
      await separateIdentity(form.identity.webId, form.identity.ownSignIn ? undefined : { email: name, password });
      return translate('app.identities.separated', { name: form.identity.username });
    });
  };

  const open = (identity: Identity) =>
    run(async () => {
      await switchTo(identity);
      return null;
    });

  const room = known ? known.most - known.identities.length : 0;
  const needsName = form && (form.kind !== 'separate' || !form.identity.ownSignIn);

  return (
    <>
      <Header title="app.titles.settings" />
      <Typography variant="h2" component="h1" sx={{ mt: 2 }}>
        {translate('app.identities.title')}
      </Typography>
      <Card sx={{ padding: 2, mt: 1 }}>
        <Typography variant="body1">{translate('app.identities.intro')}</Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
          {translate('app.identities.privacy')}
        </Typography>
      </Card>

      {done && (
        <Alert severity="success" sx={{ mt: 2 }}>
          {done}
        </Alert>
      )}
      {failure && !form && (
        <Alert severity="error" sx={{ mt: 2 }}>
          {failure}
        </Alert>
      )}

      {loading && <CircularProgress size={20} sx={{ mt: 2 }} />}
      {!loading && !known && (
        <Alert severity="info" sx={{ mt: 2 }}>
          {translate('app.identities.unavailable')}
        </Alert>
      )}
      {known && !known.main && !hasMainSession() && (
        <Alert severity="info" sx={{ mt: 2 }}>
          {translate('app.identities.from_main')}
        </Alert>
      )}

      {known?.main && (
        <Card sx={{ padding: 2, mt: 2 }}>
          {known.identities.map(identity => {
            const onScreen = identity.webId === shown?.id;
            return (
              <Box key={identity.webId} sx={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 1, py: 1 }}>
                <Avatar sx={{ width: 32, height: 32, fontSize: 14 }}>{identity.username[0]?.toUpperCase()}</Avatar>
                <Box sx={{ flex: 1, minWidth: 120 }}>
                  <Typography variant="body1" sx={{ wordBreak: 'break-word' }}>
                    @{identity.username}
                  </Typography>
                  <Typography variant="body2" color="text.secondary">
                    {translate(
                      identity.main
                        ? 'app.identities.is_main'
                        : identity.ownSignIn
                          ? 'app.identities.has_own'
                          : 'app.identities.opens_with_main'
                    )}
                  </Typography>
                </Box>
                {onScreen ? (
                  <Typography variant="body2" color="text.secondary">
                    {translate('app.identities.on_screen')}
                  </Typography>
                ) : (
                  <Button size="small" variant="outlined" onClick={() => open(identity)} disabled={busy}>
                    {translate('app.identities.switch')}
                  </Button>
                )}
                {!identity.main && !onScreen && (
                  <Button size="small" onClick={() => show({ kind: 'separate', identity })} disabled={busy}>
                    {translate(identity.ownSignIn ? 'app.identities.take_off' : 'app.identities.give_own')}
                  </Button>
                )}
              </Box>
            );
          })}
          {room > 0 && !form && (
            <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1, mt: 1 }}>
              <Button variant="contained" onClick={() => show({ kind: 'add' })}>
                {translate('app.identities.add')}
              </Button>
              <Button variant="outlined" onClick={() => show({ kind: 'bring' })}>
                {translate('app.identities.bring')}
              </Button>
            </Box>
          )}
          {room <= 0 && (
            <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
              {translate('app.identities.no_room', { count: known.most })}
            </Typography>
          )}
        </Card>
      )}

      {form && (
        <Card component="form" onSubmit={submit} sx={{ padding: 2, mt: 2 }}>
          <Typography variant="h6" component="h2">
            {translate(
              form.kind === 'separate'
                ? form.identity.ownSignIn
                  ? 'app.identities.take_off'
                  : 'app.identities.give_own'
                : `app.identities.${form.kind}`
            )}
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1, mb: 2 }}>
            {form.kind === 'separate'
              ? translate(form.identity.ownSignIn ? 'app.identities.take_off_help' : 'app.identities.give_own_help', {
                  name: form.identity.username
                })
              : translate(`app.identities.${form.kind}_help`)}
          </Typography>
          {needsName && (
            <TextField
              label={translate(
                form.kind === 'add'
                  ? 'app.identities.name'
                  : form.kind === 'bring'
                    ? 'app.identities.name_or_email'
                    : 'app.identities.email'
              )}
              type={form.kind === 'separate' ? 'email' : 'text'}
              value={name}
              onChange={event => setName(event.target.value)}
              inputProps={{ autoCapitalize: 'none', autoCorrect: 'off', spellCheck: false }}
              autoComplete="off"
              required
              fullWidth
            />
          )}
          {needsName && form.kind !== 'add' && (
            <TextField
              label={translate('app.identities.password')}
              type="password"
              value={password}
              onChange={event => setPassword(event.target.value)}
              autoComplete={form.kind === 'bring' ? 'off' : 'new-password'}
              required
              fullWidth
              sx={{ mt: 2 }}
            />
          )}
          {failure && (
            <Alert severity="error" sx={{ mt: 2 }}>
              {failure}
            </Alert>
          )}
          {busy && form.kind === 'add' && (
            <Typography variant="body2" color="text.secondary" role="status" sx={{ mt: 2 }}>
              {translate('app.identities.making')}
            </Typography>
          )}
          <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
            <Button type="submit" variant="contained" disabled={busy}>
              {busy ? <CircularProgress size={18} /> : translate('app.identities.confirm')}
            </Button>
            <Button onClick={() => show(null)} disabled={busy}>
              {translate('ra.action.cancel')}
            </Button>
          </Box>
        </Card>
      )}
    </>
  );
};

export default IdentitiesPage;
