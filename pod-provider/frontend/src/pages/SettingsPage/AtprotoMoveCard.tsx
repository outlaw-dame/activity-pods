/** Where the move of an ATProto account into this Pod stands, and the steps that are the owner's (utils/moveIn.ts). */
import React, { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { useTranslate } from 'react-admin';
import { Link } from 'react-router-dom';
import { Alert, Box, Button, Card, LinearProgress, TextField, Typography } from '@mui/material';
import { isWorking, moveApi, MoveInRequestError, problemKey } from '../../utils/moveIn';
import type { MoveStatus } from '../../utils/moveIn';

const LOOK_AGAIN_MS = 5000;

const AtprotoMoveCard = () => {
  const translate = useTranslate();
  const [status, setStatus] = useState<MoveStatus | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState('');

  const load = useCallback(async () => {
    try {
      setStatus(await moveApi.status());
      setUnavailable(false);
    } catch (_error) {
      // Moving in may be off here; the next look tells whether it was only the connection.
      setUnavailable(true);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const working = status !== null && isWorking(status);
  useEffect(() => {
    if (!working) return undefined;
    const timer = setInterval(load, LOOK_AGAIN_MS);
    return () => clearInterval(timer);
  }, [working, load]);

  const act = async (step: () => Promise<MoveStatus | void>) => {
    setBusy(true);
    setFailure(null);
    try {
      const next = await step();
      if (next) await load();
      return true;
    } catch (error) {
      setFailure((error instanceof MoveInRequestError && error.problem) || 'failed-here');
      await load();
      return false;
    } finally {
      setBusy(false);
    }
  };

  const signInAgain = () =>
    act(async () => {
      const { url } = await moveApi.connect();
      window.location.assign(url);
    });

  const finish = (event: FormEvent) => {
    event.preventDefault();
    act(() => moveApi.finish(code.trim())).then(done => {
      if (done) setCode('');
    });
  };

  // Without an answer there is nothing to say; the rest of the page still works.
  if (!status || (unavailable && status.phase === 'none')) return null;

  const { phase, media, oldServer, oldHandle, handle, records } = status;
  const problem = failure ?? status.problem ?? null;
  const missing = media ? media.gone + media.refused + media.later : 0;
  const needsSignIn = status.problem === 'sign-in-again' || status.problem === 'permission-missing';

  return (
    <Box mt={1}>
      <Card sx={{ padding: 2 }}>
        <Typography variant="h6" component="h2">
          {translate('app.move_in.card_title')}
        </Typography>

        {phase === 'none' && <Typography variant="body1">{translate('app.move_in.card_none')}</Typography>}

        {phase !== 'none' && oldHandle && (
          <Typography variant="body2" color="text.secondary" sx={{ wordBreak: 'break-word' }}>
            {translate('app.move_in.card_names', { old: oldHandle, handle })}
          </Typography>
        )}

        {problem && (
          <Alert severity="warning" sx={{ mt: 2 }}>
            {translate(problemKey(problem))}
          </Alert>
        )}

        {needsSignIn && (
          <Button variant="contained" onClick={signInAgain} disabled={busy} sx={{ mt: 2 }}>
            {oldServer
              ? translate('app.move_in.sign_in_again', { server: oldServer })
              : translate('app.move_in.sign_in_again_unnamed')}
          </Button>
        )}

        {(phase === 'copying' || phase === 'finishing') && !needsSignIn && (
          <Box sx={{ mt: 2 }} role="status">
            <Typography variant="body1">
              {translate(phase === 'copying' ? 'app.move_in.copying' : 'app.move_in.finishing')}
            </Typography>
            {typeof records === 'number' && (
              <Typography variant="body2" color="text.secondary">
                {translate('app.move_in.copied', { records, media: media?.total ?? 0 })}
              </Typography>
            )}
            {working && <LinearProgress sx={{ mt: 1 }} />}
          </Box>
        )}

        {phase === 'needs-code' && (
          <Box component="form" onSubmit={finish} sx={{ mt: 2 }}>
            <Typography variant="body1">{translate('app.move_in.needs_code', { server: oldServer })}</Typography>
            <Typography variant="body2" sx={{ mt: 1 }}>
              {translate('app.move_in.no_way_back')}
            </Typography>
            {missing > 0 && (
              <Typography variant="body2" sx={{ mt: 1 }}>
                {translate('app.move_in.media_missing', { count: missing })}
              </Typography>
            )}
            {status.emailConfirmed === false && (
              <Alert severity="warning" sx={{ mt: 2 }}>
                {translate('app.move_in.confirm_email_first')}
              </Alert>
            )}
            <Button
              variant={status.codeRequestedAt ? 'outlined' : 'contained'}
              onClick={() => act(moveApi.requestCode)}
              disabled={busy}
              sx={{ mt: 2 }}
            >
              {translate(status.codeRequestedAt ? 'app.move_in.send_code_again' : 'app.move_in.send_code')}
            </Button>
            {status.codeRequestedAt && (
              <Box mt={2} display="flex" gap={1} alignItems="flex-start" flexWrap="wrap">
                <TextField
                  size="small"
                  label={translate('app.move_in.code')}
                  value={code}
                  onChange={event => setCode(event.target.value)}
                  disabled={busy}
                  autoComplete="one-time-code"
                  inputProps={{ autoCapitalize: 'none', autoCorrect: 'off', spellCheck: false }}
                  sx={{ flex: 1, minWidth: 200 }}
                />
                <Button type="submit" variant="contained" disabled={busy || code.trim().length < 4} sx={{ mt: '10px' }}>
                  {translate('app.move_in.finish')}
                </Button>
              </Box>
            )}
          </Box>
        )}

        {(phase === 'copying' || phase === 'needs-code') && (
          <Button onClick={() => act(moveApi.stop)} disabled={busy} sx={{ mt: 1 }}>
            {translate('app.move_in.stop')}
          </Button>
        )}

        {phase === 'stopped' && (
          <Box sx={{ mt: 2 }}>
            <Typography variant="body1">{translate('app.move_in.stopped')}</Typography>
            <Button variant="contained" onClick={signInAgain} disabled={busy} sx={{ mt: 2 }}>
              {translate('app.move_in.go_on')}
            </Button>
          </Box>
        )}

        {phase === 'done' && (
          <Box sx={{ mt: 2 }}>
            <Alert severity="success">{translate('app.move_in.done', { handle })}</Alert>
            {status.server && (
              <Typography variant="body1" sx={{ mt: 2 }}>
                {translate('app.move_in.done_apps', { server: status.server })}
              </Typography>
            )}
            <Typography variant="body2" sx={{ mt: 1 }}>
              <Link to="/settings/identity">{translate('app.move_in.done_keys')}</Link>
            </Typography>
            {missing > 0 && (
              <Typography variant="body2" sx={{ mt: 1 }}>
                {translate('app.move_in.media_missing', { count: missing })}
              </Typography>
            )}
            <Typography variant="body2" sx={{ mt: 1 }}>
              {translate(status.oldAccountOff ? 'app.move_in.old_off' : 'app.move_in.old_on', { server: oldServer })}
            </Typography>
            {!status.oldAccountOff && (
              <Button onClick={() => act(moveApi.turnOffOld)} disabled={busy || needsSignIn} sx={{ mt: 1 }}>
                {translate('app.move_in.turn_off_old')}
              </Button>
            )}
          </Box>
        )}
      </Card>
    </Box>
  );
};

export default AtprotoMoveCard;
