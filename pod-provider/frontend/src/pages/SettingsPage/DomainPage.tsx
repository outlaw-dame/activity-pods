/**
 * Settings > Your own domain: the names other people see, on a domain of the person's own.
 *
 * One domain is typed once and looked at for both sides, the ATProto handle and the fediverse address. Each side needs
 * something of its own on the domain, says what, and is switched by itself, so someone can use the domain for one only.
 */
import React, { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { useTranslate } from 'react-admin';
import { Alert, Box, Button, Card, TextField, Typography } from '@mui/material';
import Header from '../../common/Header';
import { dashboardApi } from './dashboardApi';

/** A change to a domain takes a few minutes to show; the page looks for it by itself. */
const LOOK_AGAIN_MS = 15000;

const PROBLEMS = ['invalid', 'not-found', 'another-account', 'several-records', 'unreachable'];

interface Names {
  /** The name in use, without the @. */
  current: string;
  /** The name this server gave, which stays theirs. */
  server: string;
}
interface Look {
  /** The name the domain would give. */
  name: string;
  domain: string;
  problem: string | null;
  dns?: { name: string; type: string; value: string };
  web?: { url: string; body: string };
  redirect?: { from: string; to: string };
}
interface Side {
  key: 'handle' | 'fediverse';
  load: () => Promise<Names>;
  look: (domain: string) => Promise<Look>;
  /** Whether the name changed at once; if not, the server goes on trying. */
  use: (domain: string) => Promise<boolean>;
  goBack: (server: string) => Promise<boolean>;
}

type Answer = Record<string, any>;

/** The identity directory can be out of reach for a while: the handle is then the old one until it answers. */
const changeHandle = async (handle: string) =>
  ((await dashboardApi.changeAtprotoHandle(handle)) as Answer).status === 'confirmed';

const HANDLE: Side = {
  key: 'handle',
  load: async () => {
    const answer = (await dashboardApi.getAtprotoHandle()) as Answer;
    return { current: answer.handle ?? answer.serverHandle, server: answer.serverHandle };
  },
  look: async domain => {
    const answer = (await dashboardApi.checkAtprotoHandle(domain)) as Answer;
    return { ...answer, name: answer.handle, domain: answer.handle, problem: answer.problem };
  },
  use: changeHandle,
  goBack: changeHandle
};

const FEDIVERSE: Side = {
  key: 'fediverse',
  load: async () => {
    const answer = (await dashboardApi.getFediverseAddress()) as Answer;
    return { current: answer.address, server: answer.serverAddress };
  },
  look: async domain => {
    const answer = (await dashboardApi.checkFediverseAddress(domain)) as Answer;
    return { ...answer, name: answer.address ?? answer.domain, domain: answer.domain, problem: answer.problem };
  },
  use: async domain => Boolean(await dashboardApi.changeFediverseAddress(domain)),
  goBack: async () => Boolean(await dashboardApi.resetFediverseAddress())
};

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
      <Button size="small" onClick={copy} aria-label={`${translate('app.own_domain.copy')}: ${label}`}>
        {translate(copied ? 'app.own_domain.copied' : 'app.own_domain.copy')}
      </Button>
    </Box>
  );
};

const SideCard = ({ side, domain }: { side: Side; domain: string }) => {
  const translate = useTranslate();
  const [names, setNames] = useState<Names | null>(null);
  const [look, setLook] = useState<Look | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [changedTo, setChangedTo] = useState<string | null>(null);
  const [pending, setPending] = useState<string | null>(null);

  useEffect(() => {
    side
      .load()
      .then(setNames)
      // Not offered here, or an account still moving in: the card stays away.
      .catch(() => setNames(null));
  }, [side]);

  const lookAt = useCallback(async (name: string) => setLook(await side.look(name)), [side]);

  useEffect(() => {
    setLook(null);
    setFailure(null);
    setChangedTo(null);
    if (!domain) return undefined;
    let shown = true;
    side.look(domain).then(
      found => shown && setLook(found),
      error => shown && setFailure((error as Error)?.message || String(error))
    );
    return () => {
      shown = false;
    };
  }, [side, domain]);

  const waitingFor = look && look.problem && look.problem !== 'invalid' ? look.domain : null;
  useEffect(() => {
    if (!waitingFor) return undefined;
    const timer = setInterval(() => {
      if (!document.hidden) lookAt(waitingFor).catch(() => undefined);
    }, LOOK_AGAIN_MS);
    return () => clearInterval(timer);
  }, [waitingFor, lookAt]);

  useEffect(() => {
    if (!pending) return undefined;
    const timer = setInterval(async () => {
      if (document.hidden) return;
      try {
        const known = await side.load();
        if (known.current !== pending) return;
        setNames(known);
        setPending(null);
        setChangedTo(pending);
      } catch (_error) {
        // Asked again next time.
      }
    }, LOOK_AGAIN_MS);
    return () => clearInterval(timer);
  }, [side, pending]);

  const change = async (name: string, step: () => Promise<boolean>) => {
    setBusy(true);
    setFailure(null);
    try {
      const done = await step();
      if (done) setNames(known => known && { ...known, current: name });
      setChangedTo(done ? name : null);
      setPending(done ? null : name);
      setLook(null);
    } catch (error) {
      setFailure((error as Error)?.message || String(error));
    } finally {
      setBusy(false);
    }
  };

  if (!names) return null;
  const { current, server } = names;
  const problem = look?.problem && (PROBLEMS.includes(look.problem) ? look.problem : 'unreachable').replace(/-/g, '_');
  const inUse = Boolean(look && !look.problem && look.name === current);

  return (
    <Card sx={{ padding: 2, mt: 2 }}>
      <Typography variant="h6" component="h2">
        {translate(`app.own_domain.${side.key}.title`)}
      </Typography>
      <Typography variant="body1" sx={{ wordBreak: 'break-word' }}>
        @{current}
      </Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
        {translate(`app.own_domain.${side.key}.intro`)}
      </Typography>

      {changedTo && (
        <Alert severity="success" sx={{ mt: 2 }}>
          {translate('app.own_domain.changed', { name: changedTo })}
        </Alert>
      )}
      {pending && (
        <Alert severity="info" sx={{ mt: 2 }}>
          {translate('app.own_domain.pending', { name: pending })}
        </Alert>
      )}
      {failure && (
        <Alert severity="error" sx={{ mt: 2 }}>
          {translate('app.own_domain.failed', { error: failure })}
        </Alert>
      )}

      {look && (
        <Box sx={{ mt: 2 }} role="status">
          <Alert severity={problem ? 'info' : 'success'}>
            {problem
              ? translate(`app.own_domain.problem.${problem}`, { domain: look.domain })
              : translate('app.own_domain.ready', { domain: look.domain })}
          </Alert>
          {problem && look.dns && (
            <>
              <Typography variant="body2" sx={{ mt: 2 }}>
                {translate('app.own_domain.add_record')}
              </Typography>
              <CopyLine label={translate('app.own_domain.record_name')} value={look.dns.name} />
              <CopyLine label={translate('app.own_domain.record_type')} value={look.dns.type} />
              <CopyLine label={translate('app.own_domain.record_value')} value={look.dns.value} />
            </>
          )}
          {problem && look.web && (
            <Box component="details" sx={{ mt: 2 }}>
              <Typography component="summary" variant="body2" sx={{ cursor: 'pointer' }}>
                {translate('app.own_domain.no_dns')}
              </Typography>
              <CopyLine label={translate('app.own_domain.file_address')} value={look.web.url} />
              <CopyLine label={translate('app.own_domain.file_content')} value={look.web.body} />
            </Box>
          )}
          {problem && look.redirect && (
            <>
              <Typography variant="body2" sx={{ mt: 2 }}>
                {translate('app.own_domain.add_redirect')}
              </Typography>
              <CopyLine label={translate('app.own_domain.redirect_from')} value={look.redirect.from} />
              <CopyLine label={translate('app.own_domain.redirect_to')} value={look.redirect.to} />
            </>
          )}
          {waitingFor && (
            <Typography variant="body2" color="text.secondary" sx={{ mt: 2 }}>
              {translate('app.own_domain.looking')}
            </Typography>
          )}
          {!problem && !inUse && (
            <Button
              variant="contained"
              onClick={() => change(look.name, () => side.use(look.domain))}
              disabled={busy}
              sx={{ mt: 2 }}
            >
              {translate('app.own_domain.use', { name: look.name })}
            </Button>
          )}
        </Box>
      )}

      {current !== server && (
        <Button onClick={() => change(server, () => side.goBack(server))} disabled={busy} sx={{ mt: 2 }}>
          {translate('app.own_domain.go_back', { name: server })}
        </Button>
      )}
    </Card>
  );
};

const DomainPage = () => {
  useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const [typed, setTyped] = useState('');
  const [domain, setDomain] = useState('');

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setDomain(typed.trim());
  };

  return (
    <>
      <Header title="app.titles.settings" />
      <Typography variant="h2" component="h1" sx={{ mt: 2 }}>
        {translate('app.own_domain.title')}
      </Typography>
      <Card sx={{ padding: 2, mt: 1 }}>
        <Typography variant="body1">{translate('app.own_domain.intro')}</Typography>
        <Box component="form" onSubmit={submit} sx={{ mt: 2 }}>
          <TextField
            label={translate('app.own_domain.domain')}
            placeholder="alice.com"
            value={typed}
            onChange={event => {
              setTyped(event.target.value);
              setDomain('');
            }}
            inputProps={{ autoCapitalize: 'none', autoCorrect: 'off', spellCheck: false, inputMode: 'url' }}
            fullWidth
          />
          <Button type="submit" variant="outlined" disabled={!typed.trim()} sx={{ mt: 1 }}>
            {translate('app.own_domain.check')}
          </Button>
        </Box>
      </Card>
      <SideCard side={HANDLE} domain={domain} />
      <SideCard side={FEDIVERSE} domain={domain} />
    </>
  );
};

export default DomainPage;
