/** The handle that Bluesky and other ATProto apps show: this server's name, or a domain of the person's own. */
import React, { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { useTranslate } from 'react-admin';
import { Alert, Box, Button, Card, TextField, Typography } from '@mui/material';
import { dashboardApi } from './dashboardApi';

/** A new DNS record takes a few minutes to show; the page looks for it by itself. */
const LOOK_AGAIN_MS = 15000;

interface Handles {
  handle: string | null;
  serverHandle: string;
}
interface HandleCheck {
  handle: string;
  problem: string | null;
  dns?: { name: string; type: string; value: string };
  web?: { url: string; body: string };
}

const PROBLEMS = ['invalid', 'not-found', 'another-account', 'several-records', 'unreachable'];

const CopyLine = ({ label, value }: { label: string; value: string }) => {
  const translate = useTranslate();
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch (_error) {
      // Not allowed here: the text can still be selected.
    }
  };
  return (
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mt: 1 }}>
      <Box sx={{ flex: 1, minWidth: 0 }}>
        <Typography variant="caption" color="text.secondary">
          {label}
        </Typography>
        <Typography variant="body2" sx={{ wordBreak: 'break-all', fontFamily: 'monospace' }}>
          {value}
        </Typography>
      </Box>
      <Button size="small" onClick={copy} aria-label={`${translate('app.handle.copy')}: ${label}`}>
        {translate(copied ? 'app.handle.copied' : 'app.handle.copy')}
      </Button>
    </Box>
  );
};

const HandleCard = ({ onChanged }: { onChanged?: () => void }) => {
  const translate = useTranslate();
  const [handles, setHandles] = useState<Handles | null>(null);
  const [domain, setDomain] = useState('');
  const [check, setCheck] = useState<HandleCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [changedTo, setChangedTo] = useState<string | null>(null);
  /** Asked for, but the identity directory has not taken it yet. */
  const [pending, setPending] = useState<string | null>(null);

  useEffect(() => {
    dashboardApi
      .getAtprotoHandle()
      .then(answer => setHandles(answer as unknown as Handles))
      // No ATProto identity here, or one still moving in: the page around this card says so.
      .catch(() => setHandles(null));
  }, []);

  const look = useCallback(async (name: string) => {
    const answer = (await dashboardApi.checkAtprotoHandle(name)) as unknown as HandleCheck;
    setCheck(answer);
  }, []);

  const waitingFor = check && check.problem && check.problem !== 'invalid' ? check.handle : null;
  useEffect(() => {
    if (!waitingFor) return undefined;
    const timer = setInterval(() => {
      if (!document.hidden) look(waitingFor).catch(() => undefined);
    }, LOOK_AGAIN_MS);
    return () => clearInterval(timer);
  }, [waitingFor, look]);

  // The directory was out of reach, so the server keeps trying: show the new handle only once it is the account's.
  useEffect(() => {
    if (!pending) return undefined;
    const timer = setInterval(async () => {
      if (document.hidden) return;
      try {
        const known = (await dashboardApi.getAtprotoHandle()) as unknown as Handles;
        if (known.handle !== pending) return;
        setHandles(known);
        setPending(null);
        setChangedTo(pending);
      } catch (_error) {
        // Asked again next time.
      }
    }, LOOK_AGAIN_MS);
    return () => clearInterval(timer);
  }, [pending]);

  const act = async (step: () => Promise<void>) => {
    setBusy(true);
    setFailure(null);
    try {
      await step();
    } catch (error) {
      setFailure((error as Error)?.message || String(error));
    } finally {
      setBusy(false);
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setChangedTo(null);
    act(() => look(domain));
  };

  const use = (handle: string) =>
    act(async () => {
      const { status } = (await dashboardApi.changeAtprotoHandle(handle)) as { status?: string };
      if (status === 'confirmed') {
        setHandles(known => known && { ...known, handle });
        setChangedTo(handle);
        setPending(null);
      } else {
        setChangedTo(null);
        setPending(handle);
      }
      setCheck(null);
      setDomain('');
      onChanged?.();
    });

  if (!handles) return null;
  const { handle, serverHandle } = handles;

  return (
    <Box mt={1}>
      <Card sx={{ padding: 2 }}>
        <Typography variant="h6" component="h2">
          {translate('app.handle.title')}
        </Typography>
        <Typography variant="body1" sx={{ wordBreak: 'break-word' }}>
          @{handle ?? serverHandle}
        </Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
          {translate('app.handle.intro')}
        </Typography>

        {changedTo && (
          <Alert severity="success" sx={{ mt: 2 }}>
            {translate('app.handle.changed', { handle: changedTo })}
          </Alert>
        )}
        {pending && (
          <Alert severity="info" sx={{ mt: 2 }}>
            {translate('app.handle.pending', { handle: pending })}
          </Alert>
        )}
        {failure && (
          <Alert severity="error" sx={{ mt: 2 }}>
            {translate('app.handle.failed', { error: failure })}
          </Alert>
        )}

        <Box component="form" onSubmit={submit} sx={{ mt: 2 }}>
          <TextField
            label={translate('app.handle.domain')}
            placeholder="alice.com"
            value={domain}
            onChange={event => {
              setDomain(event.target.value);
              setCheck(null);
            }}
            inputProps={{ autoCapitalize: 'none', autoCorrect: 'off', spellCheck: false, inputMode: 'url' }}
            fullWidth
          />
          <Button type="submit" variant="outlined" disabled={busy || !domain.trim()} sx={{ mt: 1 }}>
            {translate('app.handle.check')}
          </Button>
        </Box>

        {check && (
          <Box sx={{ mt: 2 }} role="status">
            <Alert severity={check.problem ? 'info' : 'success'}>
              {check.problem
                ? translate(
                    `app.handle.problem.${PROBLEMS.includes(check.problem) ? check.problem : 'unreachable'}`.replace(
                      /-/g,
                      '_'
                    ),
                    { domain: check.handle }
                  )
                : translate('app.handle.ready', { domain: check.handle })}
            </Alert>
            {check.problem && check.dns && (
              <>
                <Typography variant="body2" sx={{ mt: 2 }}>
                  {translate('app.handle.add_record')}
                </Typography>
                <CopyLine label={translate('app.handle.record_name')} value={check.dns.name} />
                <CopyLine label={translate('app.handle.record_type')} value={check.dns.type} />
                <CopyLine label={translate('app.handle.record_value')} value={check.dns.value} />
                <Typography variant="body2" color="text.secondary" sx={{ mt: 2 }}>
                  {translate('app.handle.looking')}
                </Typography>
              </>
            )}
            {check.problem && check.web && (
              <Box component="details" sx={{ mt: 2 }}>
                <Typography component="summary" variant="body2" sx={{ cursor: 'pointer' }}>
                  {translate('app.handle.no_dns')}
                </Typography>
                <CopyLine label={translate('app.handle.file_address')} value={check.web.url} />
                <CopyLine label={translate('app.handle.file_content')} value={check.web.body} />
              </Box>
            )}
            {!check.problem && (
              <Button variant="contained" onClick={() => use(check.handle)} disabled={busy} sx={{ mt: 2 }}>
                {translate('app.handle.use', { domain: check.handle })}
              </Button>
            )}
          </Box>
        )}

        {handle && handle !== serverHandle && (
          <Button onClick={() => use(serverHandle)} disabled={busy} sx={{ mt: 2 }}>
            {translate('app.handle.go_back', { handle: serverHandle })}
          </Button>
        )}
      </Card>
    </Box>
  );
};

export default HandleCard;
