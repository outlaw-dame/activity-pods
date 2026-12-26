import { useEffect, useRef, useState } from 'react';
import { Button, Checkbox, FormControlLabel, Paper, Stack, Typography } from '@mui/material';
import urlJoin from 'url-join';

const messages: Record<string, string> = {
  loading: 'Loading the application’s permissions…',
  denied: 'You declined access.',
  consent_recorded: 'Your consent was recorded. Account setup is pending.',
  consent_claimed: 'The provider is checking your consent. Reload to check its status.',
  unavailable: 'The provider could not confirm your enrollment. Reload to check its status.'
};

/** The provider's view of this browser's signup enrollment. */
interface EnrollmentSession {
  state: string;
  csrfToken?: string;
  appUri?: string;
  requirements?: { required: string[]; optional: string[] };
}

// AbortSignal.any is newer than this TypeScript version's DOM types.
const AbortSignalWithAny = AbortSignal as typeof AbortSignal & { any(signals: AbortSignal[]): AbortSignal };

async function request(path: string, body: Record<string, unknown>, signal: AbortSignal): Promise<EnrollmentSession> {
  const response = await fetch(urlJoin(CONFIG.BACKEND_URL, 'api/signup-enrollment', path), {
    method: 'POST',
    credentials: 'include',
    redirect: 'error',
    cache: 'no-store',
    signal,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  if (!response.ok) throw Error('Enrollment unavailable');
  return response.json();
}

export default function SignupConsent({ resumeInteraction = false }: { resumeInteraction?: boolean }) {
  const [session, setSession] = useState<EnrollmentSession>({ state: 'loading' });
  const [selected, setSelected] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const submitted = useRef(false);
  useEffect(() => {
    const controller = new AbortController();
    request('status', {}, AbortSignalWithAny.any([controller.signal, AbortSignal.timeout(10000)]))
      .then(result => {
        if (!controller.signal.aborted) setSession(result);
      })
      .catch(() => {
        if (!controller.signal.aborted) setSession({ state: 'unavailable' });
      });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (session.state !== 'consent_recorded') return undefined;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let attempts = 0;
    const check = async () => {
      try {
        const result = await request(
          'status',
          {},
          AbortSignalWithAny.any([controller.signal, AbortSignal.timeout(5000)])
        );
        if (controller.signal.aborted) return;
        if (result.state !== 'consent_recorded') {
          setSession(result);
          return;
        }
      } catch {
        if (controller.signal.aborted) return;
      }
      if (++attempts < 12) timer = setTimeout(check, Math.min(1000 * 2 ** attempts, 10000));
      else setSession({ state: 'unavailable' });
    };
    timer = setTimeout(check, 1000);
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [session.state]);

  const decide = async (approve: boolean) => {
    if (submitted.current) return;
    submitted.current = true;
    setBusy(true);
    try {
      const result = await request(
        'consent',
        {
          approve,
          csrfToken: session.csrfToken,
          // Only offered while awaiting consent, when the provider lists the requirements.
          selected: approve ? [...session.requirements!.required, ...selected] : []
        },
        AbortSignal.timeout(35000)
      );
      setSession({ state: result.state });
    } catch {
      setSession({ state: 'unavailable' });
    }
  };

  if (session.state === 'owner_ready') {
    const href = resumeInteraction ? urlJoin(CONFIG.BACKEND_URL, '.oidc/login-completed?enrolled=1') : '/login';
    return (
      <Stack spacing={2}>
        <Typography role="status">Your account is ready.</Typography>
        <Button href={href} variant="contained">
          Continue to sign in
        </Button>
      </Stack>
    );
  }
  if (session.state !== 'awaiting_consent') {
    return <Typography role="status">{messages[session.state] || messages.unavailable}</Typography>;
  }
  return (
    <Paper sx={{ p: 3, maxWidth: 520, overflowWrap: 'anywhere' }}>
      <Stack spacing={2}>
        <Typography variant="h5" component="h1">
          Review application access
        </Typography>
        <Typography>{session.appUri}</Typography>
        {session.requirements!.required.map(id => (
          <Typography key={id}>Required: {id}</Typography>
        ))}
        {session.requirements!.optional.map(id => (
          <FormControlLabel
            key={id}
            label={id}
            control={
              <Checkbox
                disabled={busy}
                checked={selected.includes(id)}
                onChange={(_, checked) =>
                  setSelected(previous => (checked ? [...previous, id] : previous.filter(value => value !== id)))
                }
              />
            }
          />
        ))}
        <Button variant="contained" disabled={busy} onClick={() => decide(true)}>
          Allow access
        </Button>
        <Button disabled={busy} onClick={() => decide(false)}>
          Decline
        </Button>
      </Stack>
    </Paper>
  );
}
