/**
 * Bring an ATProto account here: name it, approve the move on its server's own page, and come back to sign up around
 * it. The move itself goes on under Settings (pages/SettingsPage/AtprotoMoveCard.tsx).
 */
import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { useTranslate } from 'react-admin';
import { Link, useNavigate } from 'react-router-dom';
import { Button, CircularProgress, TextField, Typography } from '@mui/material';
import {
  centeredButtonSx,
  errorFieldSx,
  labelSx,
  mutedLinkStyle,
  PageShell,
  subtitleSx,
  titleSx
} from '../layout/AuthPage';
import SurfaceCard from '../layout/SurfaceCard';
import { fieldSx } from '../config/tokens';
import {
  describeTicket,
  moveInOpen,
  MoveInRequestError,
  problemKey,
  readMoveInAnswer,
  rememberStart,
  startedHere,
  startUrl
} from '../utils/moveIn';
import type { MovingAccount } from '../utils/moveIn';
import { SignUpForm } from './LoginPage';

const pointSx = { fontSize: 14, lineHeight: 1.4, mb: 1 };

const MoveInPage = () => {
  const translate = useTranslate();
  const navigate = useNavigate();
  // Read once: the ticket then leaves the address bar and the history.
  const [answer] = useState(() => readMoveInAnswer(window.location.hash));
  const [account, setAccount] = useState<MovingAccount | null>(null);
  const [problem, setProblem] = useState<string | null>(answer.error ?? null);
  const [loading, setLoading] = useState(Boolean(answer.ticket));
  const [handle, setHandle] = useState('');
  const [leaving, setLeaving] = useState(false);

  useEffect(() => {
    if (window.location.hash) window.history.replaceState(window.history.state, '', '/move-in');
    if (answer.connected) {
      navigate('/settings/move', { replace: true });
      return;
    }
    if (!answer.ticket) {
      moveInOpen().then(open => {
        if (!open) setProblem('off');
      });
      return;
    }
    const { ticket } = answer;
    if (!startedHere()) {
      setProblem('start-again');
      setLoading(false);
      return;
    }
    describeTicket(ticket)
      .then(about => setAccount({ ticket, ...about }))
      .catch(error => setProblem(error instanceof MoveInRequestError ? error.problem : 'failed-here'))
      .finally(() => setLoading(false));
  }, [answer, navigate]);

  if (account) {
    return (
      <SignUpForm
        verifiedTransaction={false}
        interactionId={null}
        redirectTarget="/settings/move"
        movingIn={account}
        onMoveInEnded={() => {
          setAccount(null);
          setProblem('start-again');
        }}
      />
    );
  }

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    const name = handle.trim();
    if (!name) {
      setProblem('unknown-handle');
      return;
    }
    rememberStart();
    setLeaving(true);
    window.location.assign(startUrl(name));
  };

  return (
    <PageShell titleKey="app.titles.move_in">
      <SurfaceCard component="form" onSubmit={handleSubmit} sx={{ pb: 3 }}>
        <Typography component="h1" sx={titleSx}>
          {translate('app.move_in.title')}
        </Typography>
        <Typography sx={subtitleSx}>{translate('app.move_in.subtitle')}</Typography>
        {loading ? (
          <CircularProgress size={24} sx={{ display: 'block', mx: 'auto', my: 3 }} />
        ) : (
          <>
            <Typography sx={pointSx}>{translate('app.move_in.point_new_pod')}</Typography>
            <Typography sx={pointSx}>{translate('app.move_in.point_email')}</Typography>
            <Typography sx={{ ...pointSx, mb: 3 }}>{translate('app.move_in.point_old')}</Typography>
            <Typography sx={labelSx}>{translate('app.move_in.handle')}</Typography>
            <TextField
              variant="outlined"
              margin="none"
              fullWidth
              size="small"
              placeholder="you.bsky.social"
              value={handle}
              onChange={event => {
                setHandle(event.target.value);
                if (problem !== 'off') setProblem(null);
              }}
              error={problem !== null}
              helperText={problem !== null ? translate(problemKey(problem)) : translate('app.move_in.handle_help')}
              sx={{ ...(problem !== null ? errorFieldSx : fieldSx), mb: 3 }}
              inputProps={{
                'aria-label': translate('app.move_in.handle'),
                autoComplete: 'off',
                autoCapitalize: 'none',
                autoCorrect: 'off',
                spellCheck: false
              }}
            />
            <Button
              type="submit"
              variant="contained"
              disabled={leaving || problem === 'off'}
              sx={{ ...centeredButtonSx, mb: 2 }}
            >
              {leaving ? <CircularProgress size={20} sx={{ color: '#fff' }} /> : translate('app.move_in.continue')}
            </Button>
          </>
        )}
        <Typography sx={{ textAlign: 'center' }}>
          <Link to="/login?signup=true" style={mutedLinkStyle}>
            {translate('app.move_in.start_fresh')}
          </Link>
        </Typography>
      </SurfaceCard>
    </PageShell>
  );
};

export default MoveInPage;
