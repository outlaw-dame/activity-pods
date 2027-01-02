import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import urlJoin from 'url-join';
import { useLocaleState, useTranslate, useLogin, useNotify } from 'react-admin';
import { useSearchParams, Link, useNavigate } from 'react-router-dom';
import { Box, Button, Chip, TextField, Typography, CircularProgress, InputAdornment, IconButton } from '@mui/material';
import { alpha } from '@mui/material/styles';
import KeyIcon from '@mui/icons-material/Key';
import CheckCircleOutlineIcon from '@mui/icons-material/CheckCircleOutline';
import CancelOutlinedIcon from '@mui/icons-material/CancelOutlined';
import BlockOutlinedIcon from '@mui/icons-material/BlockOutlined';
import Visibility from '@mui/icons-material/Visibility';
import VisibilityOff from '@mui/icons-material/VisibilityOff';
import SignupConsent from './SignupConsent';
import {
  centeredButtonSx,
  errorFieldSx,
  labelSx,
  linkStyle,
  mutedLinkStyle,
  PageShell,
  subtitleSx,
  titleSx,
  validFieldSx
} from '../layout/AuthPage';
import SurfaceCard from '../layout/SurfaceCard';
import { colors, fieldSx } from '../config/tokens';
import { signInWithPasskey } from '../utils/passkeys';
import { resolveLoginReturn } from './loginNavigationPolicy.mjs';
import { SIGNED_OUT_NOTICE_KEY } from '../utils/signedOutNotice';
import { readPodSession } from '../utils/podSession';
import { listIdentities, mainToken, sessionFor, startSession } from '../utils/identities';
import type { Identity } from '../utils/identities';
import { PodDisabledError, saysPodDisabled } from '../utils/podDisabled';
import {
  LoginNotFinishedError,
  LoginUnavailableError,
  loginFailureMessage,
  saysWrongCredentials
} from '../utils/loginFailure';
import { moveInOpen, suggestedUsername } from '../utils/moveIn';
import type { MovingAccount } from '../utils/moveIn';

// ─── Username shape validator (mirrors backend Stage A) ───────────────────────

/** The message key of what is wrong with the username's shape, if anything. */
function getLocalUsernameError(u: string): string | null {
  if (!u || u.length < 3) return 'app.login.username_too_short';
  if (u.length > 30) return 'app.login.username_too_long';
  if (!/^[a-z0-9._-]+$/.test(u)) return 'app.login.username_characters';
  if (/^[._-]/.test(u) || /[._-]$/.test(u)) return 'app.login.username_edge_punctuation';
  if (/[._-]{2,}/.test(u)) return 'app.login.username_double_punctuation';
  if (/^\d+$/.test(u)) return 'app.login.username_only_numbers';
  return null;
}

function resolvePostLoginTarget(value: string) {
  return resolveLoginReturn(value, {
    backendUrl: CONFIG.BACKEND_URL,
    frontendOrigin: window.location.origin
  });
}

// ─── Sign-Up form ─────────────────────────────────────────────────────────────

async function finishInteraction(interactionId: string, token: string): Promise<string> {
  const response = await fetch(urlJoin(CONFIG.BACKEND_URL, '.oidc/login-completed'), {
    method: 'POST',
    credentials: 'include',
    redirect: 'error',
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify({ interactionId }),
    signal: AbortSignal.timeout(10000)
  });
  // Refused, for example, when another tab of this browser has started a newer sign-in since.
  if (!response.ok) throw new LoginNotFinishedError();
  const { returnTo } = await response.json();
  const backend = new URL(CONFIG.BACKEND_URL);
  const resume = new URL(returnTo);
  if (
    resume.origin !== backend.origin ||
    resume.username ||
    resume.password ||
    !resume.pathname.startsWith(new URL('.oidc/auth/', backend).pathname)
  ) {
    throw new Error('Invalid provider resume URL');
  }
  return resume.href;
}

interface SignUpFormProps {
  /** Not called: the page signs in by moving to /initialize. */
  onSignup?: () => void;
  interactionId: string | null;
  redirectTarget: string;
  verifiedTransaction: boolean;
  /** The ATProto account that comes along, once the person signed in at its server (pages/MoveInPage.tsx). */
  movingIn?: MovingAccount;
  /** That sign-in has ended: it has to be made again. */
  onMoveInEnded?: () => void;
}

interface SignUpErrors {
  username?: string;
  email?: string;
  password?: string;
  passwordConfirmation?: string;
  invitationCode?: string;
  birthDate?: string;
}

type UsernameStatus = 'idle' | 'checking' | 'available' | 'taken' | 'blocked';

/** A link in a NodeInfo discovery document. */
interface NodeInfoLink {
  rel?: string;
  href?: string;
}

export const SignUpForm = ({
  interactionId,
  redirectTarget,
  verifiedTransaction,
  movingIn,
  onMoveInEnded
}: SignUpFormProps) => {
  const [locale] = useLocaleState();
  const translate = useTranslate();
  const notify = useNotify();
  const loginHref = `/login${
    interactionId || redirectTarget
      ? `?${new URLSearchParams({
          ...(interactionId ? { interaction_id: interactionId } : {}),
          ...(redirectTarget ? { redirect: redirectTarget } : {})
        }).toString()}`
      : ''
  }`;

  const [username, setUsername] = useState(() => suggestedUsername(movingIn?.oldHandle));
  const [canMoveIn, setCanMoveIn] = useState(false);
  const [email, setEmail] = useState('');
  const [invitation, setInvitation] = useState('');
  // Invitation-only signup: the provider says so in its NodeInfo metadata.
  const [invitationRequired, setInvitationRequired] = useState(false);
  const [invitationCode, setInvitationCode] = useState('');
  // The same for a birth date: who is under 13 can't sign up.
  const [birthDateRequired, setBirthDateRequired] = useState(false);
  const [birthDate, setBirthDate] = useState('');
  const [password, setPassword] = useState('');
  const [passwordConfirmation, setPasswordConfirmation] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errors, setErrors] = useState<SignUpErrors>({});

  // 'idle' | 'checking' | 'available' | 'taken' | 'blocked'
  const [usernameStatus, setUsernameStatus] = useState<UsernameStatus>('idle');
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const abortRef = useRef<AbortController | null>(null);

  // ── Can an ATProto account be brought along? ───────────────────────────────
  useEffect(() => {
    if (verifiedTransaction || movingIn) return undefined;
    const controller = new AbortController();
    moveInOpen(controller.signal).then(open => {
      if (!controller.signal.aborted) setCanMoveIn(open);
    });
    return () => controller.abort();
  }, [verifiedTransaction, movingIn]);

  // ── Does this provider require an invitation code? (NodeInfo metadata) ──────
  useEffect(() => {
    if (verifiedTransaction || !CONFIG.BACKEND_URL) return undefined;
    const controller = new AbortController();
    const backendOrigin = new URL(CONFIG.BACKEND_URL).origin;
    fetch(urlJoin(CONFIG.BACKEND_URL, '.well-known/nodeinfo'), { signal: controller.signal, redirect: 'error' })
      .then(res => (res.ok ? res.json() : null))
      .then(links => {
        const href = links?.links?.find((link: NodeInfoLink | undefined) =>
          /\/ns\/schema\/2\.[01]$/.test(link?.rel || '')
        )?.href;
        // Only the provider's own NodeInfo document is read.
        if (!href || new URL(href, backendOrigin).origin !== backendOrigin) return null;
        return fetch(new URL(href, backendOrigin).href, { signal: controller.signal, redirect: 'error' }).then(res =>
          res.ok ? res.json() : null
        );
      })
      .then(nodeinfo => {
        if (controller.signal.aborted) return;
        setInvitationRequired(nodeinfo?.metadata?.invitationRequired === true);
        setBirthDateRequired(nodeinfo?.metadata?.birthDateRequired === true);
      })
      .catch(() => {
        // The server is the final arbiter: it answers SIGNUP_INVITATION_REQUIRED when a code is needed,
        // and SIGNUP_BIRTH_DATE_REQUIRED when a birth date is.
      });
    return () => controller.abort();
  }, [verifiedTransaction]);

  // ── Debounced real-time availability check ────────────────────────────────
  useEffect(() => {
    const u = username.trim().toLowerCase();

    if (!u) {
      setUsernameStatus('idle');
      setSuggestions([]);
      setErrors(prev => {
        const e = { ...prev };
        delete e.username;
        return e;
      });
      return;
    }

    const localErr = getLocalUsernameError(u);
    if (localErr) {
      setErrors(prev => ({ ...prev, username: translate(localErr) }));
      setUsernameStatus('idle');
      setSuggestions([]);
      return;
    }

    // Shape passes — clear local error and start debounced network check
    setErrors(prev => {
      const e = { ...prev };
      delete e.username;
      return e;
    });
    setUsernameStatus('checking');
    setSuggestions([]);

    const controller = new AbortController();
    abortRef.current = controller;

    const timer = setTimeout(() => {
      const url = `${urlJoin(CONFIG.BACKEND_URL, 'v1/usernames/available')}?username=${encodeURIComponent(u)}`;
      fetch(url, { signal: controller.signal })
        .then(res => res.json())
        .then(data => {
          if (controller.signal.aborted) return;
          if (data.available) {
            setUsernameStatus('available');
            setSuggestions([]);
          } else if (data.taken) {
            setUsernameStatus('taken');
            setSuggestions(data.suggestions || []);
          } else {
            setUsernameStatus('blocked');
            setSuggestions(data.suggestions || []);
          }
        })
        .catch(err => {
          if (err.name === 'AbortError') return;
          // Network error or rate limit — fail silently; backend is the final arbiter
          setUsernameStatus('idle');
          setSuggestions([]);
        });
    }, 400);

    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [username, translate]);

  const validate = () => {
    const errs: SignUpErrors = {};
    const u = username.trim().toLowerCase();
    const usernameErr = getLocalUsernameError(u);
    if (usernameErr) {
      errs.username = translate(usernameErr);
    } else if (usernameStatus === 'taken') {
      errs.username = translate('app.login.username_taken');
    } else if (usernameStatus === 'blocked') {
      errs.username = translate('app.login.username_unavailable');
    }
    if (!password || password.length < 8) errs.password = translate('app.login.password_too_short', { count: 8 });
    else if (!verifiedTransaction && password !== passwordConfirmation) {
      errs.passwordConfirmation = translate('app.login.passwords_differ');
    }
    if (birthDateRequired && !verifiedTransaction && !birthDate) {
      errs.birthDate = translate('app.login.birth_date_required');
    }
    if (invitationRequired && !verifiedTransaction && !invitationCode.trim()) {
      errs.invitationCode = translate('app.login.invitation_required');
    } else if (invitationRequired && !verifiedTransaction && /^[0-9A-HJKMNP-TV-Z]{26}$/.test(invitationCode.trim())) {
      // An invitation's id (a 26-character ULID) is shown next to its code, but only the code admits a signup.
      errs.invitationCode = translate('app.login.invitation_is_id');
    }
    return errs;
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const errs = validate();
    if (Object.keys(errs).length) {
      setErrors(errs);
      return;
    }

    setLoading(true);
    setErrors({});
    try {
      const account = { username, email, password, profile: { displayName: username } };
      if (verifiedTransaction && invitation) {
        const verification = await fetch(urlJoin(CONFIG.BACKEND_URL, 'api/signup-enrollment/verify'), {
          method: 'POST',
          credentials: 'include',
          redirect: 'error',
          cache: 'no-store',
          signal: AbortSignal.timeout(10000),
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ invitation, account })
        });
        if (!verification.ok) {
          notify(translate('app.login.invitation_verification_failed'), { type: 'error' });
          return;
        }
        setInvitation('');
      }
      const res = await fetch(
        urlJoin(CONFIG.BACKEND_URL, verifiedTransaction ? 'api/accounts/create' : 'auth/signup'),
        {
          credentials: verifiedTransaction ? 'include' : 'same-origin',
          redirect: 'error',
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(
            verifiedTransaction
              ? { browserSignupTransaction: true, ...account }
              : {
                  // Accounts take lowercase usernames only, and the availability check already compares in lowercase.
                  username: username.trim().toLowerCase(),
                  email,
                  password,
                  'schema:knowsLanguage': locale,
                  ...(invitationCode.trim() ? { invitationCode: invitationCode.trim() } : {}),
                  ...(birthDate ? { birthDate } : {}),
                  ...(movingIn ? { moveInTicket: movingIn.ticket } : {})
                }
          )
        }
      );

      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        const msg = data?.message || data?.error || translate('app.login.signup_failed');
        if (movingIn && data?.type === 'MOVE_IN_TICKET_ENDED') {
          onMoveInEnded?.();
          return;
        }
        if (data?.type === 'SIGNUP_BIRTH_DATE_REQUIRED' || data?.type === 'SIGNUP_UNDER_AGE') {
          setBirthDateRequired(true);
          setErrors({
            birthDate: translate(
              data.type === 'SIGNUP_UNDER_AGE' ? 'app.login.birth_date_under_age' : 'app.login.birth_date_required'
            )
          });
        } else if (data?.type === 'SIGNUP_INVITATION_REQUIRED' || data?.type === 'SIGNUP_INVITATION_INVALID') {
          setInvitationRequired(true);
          setErrors({
            // The provider's own text is English; these two answers have a translation here.
            invitationCode: translate(
              data.type === 'SIGNUP_INVITATION_REQUIRED'
                ? 'app.login.invitation_required'
                : 'app.login.invitation_invalid'
            )
          });
        } else if (msg.toLowerCase().includes('username')) setErrors({ username: msg });
        else if (msg.toLowerCase().includes('email')) setErrors({ email: msg });
        else notify(msg, { type: 'error' });
        return;
      }

      const data = await res.json().catch(() => null);
      if (res.status === 202 && data?.state === 'awaiting_consent') {
        window.location.assign(interactionId ? '/login?enrollment=1&resume=1' : '/login?enrollment=1');
        return;
      }
      const { token, webId } = data || {};

      if (!token || !webId) {
        // Backend returns 200+empty body when username is already taken (Moleculer plain-Error quirk)
        setErrors({ username: translate('app.login.username_taken_choose_another') });
        return;
      }

      startSession(token, webId);

      const redirectParam = interactionId
        ? await finishInteraction(interactionId, token)
        : redirectTarget || '/network';
      window.location.href = `/initialize?redirect=${encodeURIComponent(redirectParam)}`;
    } catch (err) {
      notify('app.notification.signup_network_error', { type: 'error' });
    } finally {
      setLoading(false);
    }
  };

  const instanceHost = CONFIG.BACKEND_URL ? new URL(CONFIG.BACKEND_URL).host : 'yourpod.example.org';

  return (
    <PageShell titleKey="app.titles.signup">
      <SurfaceCard component="form" onSubmit={handleSubmit} sx={{ pb: 3 }}>
        <Typography component="h1" sx={titleSx}>
          {translate('app.login.signup')}
        </Typography>
        <Typography sx={subtitleSx}>{translate('app.login.signup_subtitle')}</Typography>
        {movingIn && (
          <Box sx={{ fontSize: 14, lineHeight: 1.4, mb: 3 }}>
            <Typography sx={{ fontSize: 14, fontWeight: 500, wordBreak: 'break-word' }}>
              {translate('app.move_in.bringing', { handle: movingIn.oldHandle })}
            </Typography>
            <Typography sx={{ fontSize: 14, color: colors.muted }}>
              {translate(movingIn.keepsHandle ? 'app.move_in.keeps_handle' : 'app.move_in.new_handle')}
            </Typography>
            {movingIn.emailConfirmed === false && (
              <Typography role="alert" sx={{ fontSize: 14, color: colors.dangerText, mt: 1 }}>
                {translate('app.move_in.confirm_email_first')}
              </Typography>
            )}
          </Box>
        )}

        <Typography sx={labelSx}>{translate('app.login.username')}</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          placeholder={translate('app.login.username_placeholder')}
          value={username}
          onChange={e => setUsername(e.target.value)}
          error={!!errors.username}
          helperText={errors.username || translate('app.login.username_help')}
          sx={{
            ...(errors.username ? errorFieldSx : usernameStatus === 'available' ? validFieldSx : fieldSx),
            mb: 1
          }}
          inputProps={{ 'aria-label': translate('app.login.username'), autoComplete: 'off', spellCheck: false }}
          InputProps={{
            endAdornment: (
              <InputAdornment position="end" sx={{ mr: 0.25 }}>
                {usernameStatus === 'checking' && <CircularProgress size={14} sx={{ color: '#aaa' }} />}
                {usernameStatus === 'available' && <CheckCircleOutlineIcon sx={{ fontSize: 18, color: '#4CAF50' }} />}
                {usernameStatus === 'taken' && <CancelOutlinedIcon sx={{ fontSize: 18, color: '#f44336' }} />}
                {usernameStatus === 'blocked' && <BlockOutlinedIcon sx={{ fontSize: 18, color: '#FF9800' }} />}
              </InputAdornment>
            )
          }}
        />

        {suggestions.length > 0 && (
          <Box sx={{ mb: 2 }}>
            <Typography sx={{ fontSize: 11, color: colors.muted, mb: 0.75 }}>
              {translate('app.login.username_suggestions')}
            </Typography>
            <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75 }}>
              {suggestions.map(s => (
                <Chip
                  key={s}
                  label={s}
                  size="small"
                  onClick={() => setUsername(s)}
                  sx={{
                    fontSize: 12,
                    height: 26,
                    cursor: 'pointer'
                  }}
                />
              ))}
            </Box>
          </Box>
        )}

        <Typography sx={labelSx}>{translate('app.login.email')}</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          type="email"
          placeholder={translate('app.login.email_placeholder')}
          value={email}
          onChange={e => setEmail(e.target.value)}
          error={!!errors.email}
          helperText={errors.email}
          sx={{ ...fieldSx, mb: 2 }}
          inputProps={{ 'aria-label': translate('app.login.email') }}
        />

        <Typography sx={labelSx}>{translate('app.login.password')}</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          type={showPassword ? 'text' : 'password'}
          placeholder="••••••••••"
          value={password}
          onChange={e => setPassword(e.target.value)}
          error={!!errors.password}
          helperText={errors.password}
          sx={{ ...(errors.password ? errorFieldSx : fieldSx), mb: verifiedTransaction ? 3 : '4px' }}
          inputProps={{ 'aria-label': translate('app.login.password') }}
          InputProps={{
            endAdornment: (
              <InputAdornment position="end">
                <IconButton
                  size="small"
                  onClick={() => setShowPassword(v => !v)}
                  edge="end"
                  aria-label={
                    showPassword ? translate('app.login.hide_characters') : translate('app.login.show_characters')
                  }
                >
                  {showPassword ? <VisibilityOff fontSize="small" /> : <Visibility fontSize="small" />}
                </IconButton>
              </InputAdornment>
            )
          }}
        />

        {!verifiedTransaction && (
          <TextField
            variant="outlined"
            margin="none"
            fullWidth
            size="small"
            type={showPassword ? 'text' : 'password'}
            placeholder="••••••••••"
            value={passwordConfirmation}
            onChange={e => setPasswordConfirmation(e.target.value)}
            error={!!errors.passwordConfirmation}
            helperText={errors.passwordConfirmation}
            sx={{ ...(errors.passwordConfirmation ? errorFieldSx : fieldSx), mb: 3 }}
            inputProps={{ 'aria-label': translate('app.login.confirm_password'), autoComplete: 'new-password' }}
          />
        )}

        {birthDateRequired && !verifiedTransaction && (
          <>
            <Typography sx={labelSx}>{translate('app.login.birth_date')}</Typography>
            <TextField
              variant="outlined"
              margin="none"
              fullWidth
              size="small"
              type="date"
              value={birthDate}
              onChange={e => setBirthDate(e.target.value)}
              error={!!errors.birthDate}
              helperText={errors.birthDate || translate('app.login.birth_date_help')}
              sx={{ ...fieldSx, mb: 2 }}
              inputProps={{
                'aria-label': translate('app.login.birth_date'),
                autoComplete: 'bday',
                max: new Date().toISOString().slice(0, 10)
              }}
            />
          </>
        )}

        {invitationRequired && !verifiedTransaction && (
          <>
            <Typography sx={labelSx}>{translate('app.login.invitation_code')}</Typography>
            {/* A plain text field: as a second password field, browsers (Safari's suggested strong password,
                password managers) fill it with the new account's password, and the masked value hides that. */}
            <TextField
              variant="outlined"
              margin="none"
              fullWidth
              size="small"
              type="text"
              name="invitation-code"
              placeholder={translate('app.login.invitation_code')}
              value={invitationCode}
              onChange={e => setInvitationCode(e.target.value)}
              error={!!errors.invitationCode}
              helperText={errors.invitationCode || translate('app.login.invitation_code_help')}
              sx={{ ...fieldSx, mb: 2 }}
              inputProps={{
                'aria-label': translate('app.login.invitation_code'),
                autoComplete: 'off',
                autoCapitalize: 'none',
                autoCorrect: 'off',
                spellCheck: false,
                'data-1p-ignore': true,
                'data-lpignore': 'true'
              }}
            />
          </>
        )}
        {verifiedTransaction && (
          <TextField
            variant="outlined"
            margin="none"
            label={translate('app.login.local_invitation')}
            type="password"
            fullWidth
            autoComplete="off"
            size="small"
            value={invitation}
            onChange={event => setInvitation(event.target.value)}
            helperText={translate('app.login.local_invitation_help')}
            sx={{ mb: 2 }}
          />
        )}
        <Button type="submit" variant="contained" disabled={loading} sx={centeredButtonSx}>
          {loading ? <CircularProgress size={20} sx={{ color: '#fff' }} /> : translate('app.login.signup')}
        </Button>

        <Typography sx={{ fontSize: 14, color: colors.muted, textAlign: 'center' }}>
          {translate('app.login.have_account')}{' '}
          <Link to={loginHref} style={linkStyle}>
            {translate('app.login.login')}
          </Link>
        </Typography>
        {canMoveIn && (
          <Typography sx={{ fontSize: 14, color: colors.muted, textAlign: 'center', mt: 1 }}>
            <Link to="/move-in" style={linkStyle}>
              {translate('app.move_in.bring_link')}
            </Link>
          </Typography>
        )}
      </SurfaceCard>
    </PageShell>
  );
};

// ─── Log-In form ──────────────────────────────────────────────────────────────

interface LogInFormProps {
  /** Not called: the form navigates once signed in. */
  onLogin?: () => void;
  interactionId: string | null;
  redirectTarget: string;
  /** The site an app sign-in goes to, as the Pod's OIDC provider named it. */
  appHost?: string | null;
}

// A host name, with an optional port: nothing else from the address is shown.
const APP_HOST =
  /^(?=.{1,253}(?::\d{1,5})?$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::\d{1,5})?$/i;

const LogInForm = ({ onLogin, interactionId, redirectTarget, appHost }: LogInFormProps) => {
  const translate = useTranslate();
  const login = useLogin();
  const notify = useNotify();
  const navigate = useNavigate();

  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [passkeyLoading, setPasskeyLoading] = useState(false);
  const [passwordError, setPasswordError] = useState('');
  // An app is asking for a sign-in and this browser is already signed in to the Pod: offer that account.
  const [podSession, setPodSession] = useState(() => (interactionId ? readPodSession(CONFIG.BACKEND_URL) : null));
  // The identities this sign-in opens, for an app that is to get one of them.
  const [choice, setChoice] = useState<{ token: string; identities: Identity[] } | null>(null);

  // Who is signed in here already may have several. Until that is known the one on screen is offered, as ever.
  useEffect(() => {
    const token = podSession && mainToken();
    if (!token) return undefined;
    let shown = true;
    listIdentities(token)
      .then(({ main, identities }) => shown && main && identities.length > 1 && setChoice({ token, identities }))
      .catch(() => undefined);
    return () => {
      shown = false;
    };
  }, [podSession]);

  // A password change ends every sign-in, this one included, and changing passkeys needs a recent sign-in; the
  // settings page leaves a note to show here.
  useEffect(() => {
    try {
      const notice = window.sessionStorage.getItem(SIGNED_OUT_NOTICE_KEY);
      if (notice === 'password_changed') {
        window.sessionStorage.removeItem(SIGNED_OUT_NOTICE_KEY);
        notify('app.notification.password_changed_sign_in_again', { type: 'info' });
      } else if (notice === 'passkey_reauth') {
        window.sessionStorage.removeItem(SIGNED_OUT_NOTICE_KEY);
        notify('app.notification.passkey_sign_in_again', { type: 'info' });
      } else if (notice === 'identities_reauth') {
        window.sessionStorage.removeItem(SIGNED_OUT_NOTICE_KEY);
        notify('app.identities.sign_in_again', { type: 'info' });
      }
    } catch (_error) {
      // Storage may be unavailable (private mode); the form still works.
    }
  }, [notify]);

  const normalizeIdentifier = (value: string) => {
    const raw = String(value || '').trim();
    if (!raw) return '';

    // Accept fediverse-style input like "@username@host" and map it to local username.
    const handleMatch = raw.match(/^@([a-zA-Z0-9._-]+)@[^@\s]+$/);
    if (handleMatch?.[1]) return handleMatch[1];

    // Also accept "@username" shorthand.
    if (raw.startsWith('@') && !raw.slice(1).includes('@')) {
      return raw.slice(1);
    }

    return raw;
  };

  const signupHref = `/login?${new URLSearchParams({
    signup: 'true',
    ...(interactionId ? { interaction_id: interactionId } : {}),
    ...(redirectTarget ? { redirect: redirectTarget } : {})
  }).toString()}`;

  const handleSubmit = async (e: FormEvent, options: { redirectAfterLogin?: string } = {}) => {
    e.preventDefault();
    if (!identifier || !password) {
      setPasswordError(translate('app.login.fill_all_fields'));
      return;
    }

    setLoading(true);
    setPasswordError('');
    try {
      const redirectTargetResolved = resolvePostLoginTarget(options.redirectAfterLogin || redirectTarget || '/network');
      const normalizedIdentifier = normalizeIdentifier(identifier);
      if (interactionId) {
        const response = await fetch(urlJoin(CONFIG.BACKEND_URL, 'auth/login'), {
          method: 'POST',
          credentials: 'include',
          cache: 'no-store',
          redirect: 'error',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: normalizedIdentifier, password }),
          signal: AbortSignal.timeout(10000)
        });
        if (!response.ok) {
          const answer = await response.json().catch(() => null);
          if (saysPodDisabled(answer)) throw new PodDisabledError();
          if (!saysWrongCredentials(response.status, answer)) throw new LoginUnavailableError();
          throw new Error('Provider login failed');
        }
        const { token } = await response.json();
        if (typeof token !== 'string' || !token) throw new Error('Provider credential missing');
        await chooseOrFinish(token);
        return;
      }
      await login(
        { username: normalizedIdentifier, password },
        redirectTargetResolved.mode === 'internal' ? redirectTargetResolved.url : '/network'
      );
      if (redirectTargetResolved.mode === 'external') {
        window.location.href = redirectTargetResolved.url;
      } else {
        navigate(redirectTargetResolved.url, { replace: true });
      }
    } catch (err) {
      setPasswordError(translate(loginFailureMessage(err)));
    } finally {
      setLoading(false);
    }
  };

  /** After a sign-in for an app: straight on, or the question which identity the app gets. */
  const chooseOrFinish = async (token: string) => {
    const known = await listIdentities(token).catch(() => null);
    if (known?.main && known.identities.length > 1) setChoice({ token, identities: known.identities });
    else window.location.assign(await finishInteraction(interactionId!, token));
  };

  const handleIdentity = async (identity: Identity) => {
    setLoading(true);
    try {
      window.location.assign(await finishInteraction(interactionId!, await sessionFor(choice!.token, identity)));
    } catch (err) {
      // That sign-in has ended: it is made again with the password.
      setChoice(null);
      setPodSession(null);
      setPasswordError(translate('app.login.enter_password_to_continue'));
      setLoading(false);
    }
  };

  // Only on the person's own click: an app must not get a sign-in just by opening this page.
  const handleContinue = async () => {
    setLoading(true);
    try {
      // This button only shows for a remembered Pod session, which is only read when an app asks (interactionId).
      window.location.assign(await finishInteraction(interactionId!, podSession!.token));
    } catch (err) {
      // The Pod no longer accepts that sign-in (a password change ends it), so ask for the password.
      setPodSession(null);
      setIdentifier(podSession!.username);
      setPasswordError(translate('app.login.enter_password_to_continue'));
      setLoading(false);
    }
  };

  const handlePasskey = async () => {
    setPasskeyLoading(true);
    setPasswordError('');
    try {
      const { token, webId } = await signInWithPasskey();
      if (!token || !webId) {
        throw new Error(translate('app.passkey.no_token'));
      }

      startSession(token, webId);

      if (interactionId) {
        await chooseOrFinish(token);
        return;
      }
      const redirectTargetResolved = resolvePostLoginTarget(redirectTarget || '/network');
      window.location.href = redirectTargetResolved.url;
    } catch (err) {
      notify(
        err instanceof LoginNotFinishedError
          ? 'app.login.login_not_finished'
          : (err as Error).message || translate('app.passkey.sign_in_failed'),
        { type: 'error' }
      );
    } finally {
      setPasskeyLoading(false);
    }
  };

  const instanceHost = CONFIG.BACKEND_URL ? new URL(CONFIG.BACKEND_URL).host : 'yourpod.example.org';

  return (
    <PageShell titleKey="app.titles.login">
      <SurfaceCard component="form" onSubmit={handleSubmit} sx={{ pb: 3 }}>
        <Typography component="h1" sx={titleSx}>
          {translate('app.login.login')}
        </Typography>
        <Typography sx={subtitleSx}>{translate('app.login.login_subtitle')}</Typography>
        {interactionId && (
          <Typography sx={{ fontSize: 14, color: colors.muted, mb: 2, textAlign: 'center' }}>
            {appHost && APP_HOST.test(appHost)
              ? translate('app.helper.app_sign_in', { host: appHost })
              : translate('app.helper.app_sign_in_unnamed')}
          </Typography>
        )}

        {choice && (
          <Box sx={{ mb: 2 }}>
            <Typography sx={{ ...labelSx, textAlign: 'center' }}>
              {translate('app.identities.which_for_app')}
            </Typography>
            {choice.identities.map(identity => (
              <Button
                key={identity.webId}
                type="button"
                fullWidth
                variant="contained"
                onClick={() => handleIdentity(identity)}
                disabled={loading || passkeyLoading}
                sx={{ mb: 1 }}
              >
                {translate('app.login.continue_as', { username: identity.username })}
              </Button>
            ))}
            <Typography sx={{ fontSize: 14, color: colors.muted, textAlign: 'center' }}>
              {translate('app.login.or_other_account')}
            </Typography>
          </Box>
        )}
        {podSession && !choice && (
          <>
            <Button
              type="button"
              fullWidth
              variant="contained"
              onClick={handleContinue}
              disabled={loading || passkeyLoading}
              sx={{ mb: 1 }}
            >
              {translate('app.login.continue_as', { username: podSession.username })}
            </Button>
            <Typography sx={{ fontSize: 14, color: colors.muted, mb: 2, textAlign: 'center' }}>
              {translate('app.login.or_other_account')}
            </Typography>
          </>
        )}

        <Typography sx={labelSx}>{translate('app.login.identifier')}</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          placeholder={translate('app.login.identifier_placeholder')}
          value={identifier}
          onChange={e => setIdentifier(e.target.value)}
          sx={{ ...fieldSx, mb: 1 }}
          inputProps={{ 'aria-label': translate('app.login.identifier_short') }}
          autoComplete="username"
        />

        <Typography sx={labelSx}>{translate('app.login.password')}</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          type={showPassword ? 'text' : 'password'}
          placeholder="••••••••••"
          value={password}
          onChange={e => setPassword(e.target.value)}
          error={!!passwordError}
          helperText={passwordError}
          sx={passwordError ? { ...errorFieldSx, mb: '4px' } : { ...fieldSx, mb: '4px' }}
          inputProps={{ 'aria-label': translate('app.login.password') }}
          autoComplete="current-password"
          InputProps={{
            endAdornment: (
              <InputAdornment position="end">
                <IconButton
                  size="small"
                  onClick={() => setShowPassword(v => !v)}
                  edge="end"
                  aria-label={
                    showPassword ? translate('app.login.hide_characters') : translate('app.login.show_characters')
                  }
                >
                  {showPassword ? <VisibilityOff fontSize="small" /> : <Visibility fontSize="small" />}
                </IconButton>
              </InputAdornment>
            )
          }}
        />

        <Link to="/login?reset_password=1" style={{ ...mutedLinkStyle, padding: '0 4px' }}>
          {translate('app.login.forgot_password')}
        </Link>

        <Box sx={{ display: 'flex', justifyContent: 'center', gap: 1, mt: 3, mb: 1 }}>
          <Button
            onClick={handlePasskey}
            disabled={loading || passkeyLoading}
            startIcon={<KeyIcon />}
            sx={{
              px: 1.5,
              color: 'primary.dark',
              border: '1px solid',
              borderColor: theme => alpha(theme.palette.primary.main, 0.25),
              backgroundColor: theme => alpha(theme.palette.primary.main, 0.1),
              '&:hover': { backgroundColor: theme => alpha(theme.palette.primary.main, 0.18) }
            }}
          >
            {passkeyLoading ? translate('app.passkey.waiting') : translate('app.passkey.use')}
          </Button>
          <Button type="submit" variant="contained" disabled={loading || passkeyLoading}>
            {loading ? <CircularProgress size={18} sx={{ color: '#fff' }} /> : translate('app.login.login')}
          </Button>
        </Box>

        <Typography sx={{ fontSize: 14, color: colors.muted, textAlign: 'center' }}>
          {translate('app.login.new_here')}{' '}
          <Link to={signupHref} style={linkStyle}>
            {translate('app.login.signup')}
          </Link>
        </Typography>
      </SurfaceCard>
    </PageShell>
  );
};

// ─── Password reset ───────────────────────────────────────────────────────────

const RESET_MIN_PASSWORD_LENGTH = 8;

async function postAuth(
  pathname: string,
  body: Record<string, unknown>
): Promise<{ status: number; type: string } | null> {
  const response = await fetch(urlJoin(CONFIG.BACKEND_URL, pathname), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  if (response.ok) return null;
  let type = '';
  try {
    type = (await response.json())?.type || '';
  } catch {
    // An answer without JSON keeps the generic message.
  }
  return { status: response.status, type };
}

const ResetRequestForm = () => {
  const translate = useTranslate();
  const [email, setEmail] = useState('');
  const [loading, setLoading] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!email.trim().includes('@')) {
      setError(translate('app.login.email_missing'));
      return;
    }
    setError('');
    setLoading(true);
    try {
      const failure = await postAuth('auth/reset_password', { email: email.trim() });
      if (failure) setError(translate('app.login.reset_send_failed'));
      else setSent(true);
    } catch {
      setError(translate('app.login.server_unreachable'));
    } finally {
      setLoading(false);
    }
  };

  return (
    <PageShell titleKey="app.titles.login">
      <SurfaceCard component="form" onSubmit={handleSubmit} sx={{ pb: 3 }}>
        <Typography component="h1" sx={titleSx}>
          {translate('app.login.reset_password')}
        </Typography>
        {sent ? (
          <Typography sx={{ fontSize: 14, lineHeight: 1.4, mb: 3 }}>{translate('app.login.reset_sent')}</Typography>
        ) : (
          <>
            <Typography sx={subtitleSx}>{translate('app.login.reset_subtitle')}</Typography>
            <Typography sx={labelSx}>{translate('app.login.email_address')}</Typography>
            <TextField
              variant="outlined"
              margin="none"
              fullWidth
              size="small"
              type="email"
              placeholder={translate('app.login.email_example')}
              value={email}
              onChange={e => setEmail(e.target.value)}
              error={!!error}
              helperText={error}
              sx={error ? { ...errorFieldSx, mb: 3 } : { ...fieldSx, mb: 3 }}
              inputProps={{ 'aria-label': translate('app.login.email') }}
              autoComplete="email"
            />
            <Button type="submit" variant="contained" disabled={loading} sx={centeredButtonSx}>
              {loading ? <CircularProgress size={18} sx={{ color: '#fff' }} /> : translate('app.login.send_link')}
            </Button>
          </>
        )}
        <Box sx={{ display: 'flex', justifyContent: 'center' }}>
          <Link to="/login" style={mutedLinkStyle}>
            {translate('app.login.back_to_login')}
          </Link>
        </Box>
      </SurfaceCard>
    </PageShell>
  );
};

const NewPasswordForm = ({ token }: { token: string }) => {
  const translate = useTranslate();
  const navigate = useNavigate();
  const notify = useNotify();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [linkInvalid, setLinkInvalid] = useState(false);

  // Take the token out of the address bar, so it is not kept in history or sent on as a referrer.
  useEffect(() => {
    if (typeof window !== 'undefined' && window.history?.replaceState) {
      window.history.replaceState(window.history.state, '', '/login?new_password=true');
    }
  }, []);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!email.trim().includes('@')) return setError(translate('app.login.email_missing'));
    if (password.length < RESET_MIN_PASSWORD_LENGTH) {
      return setError(translate('app.login.new_password_too_short', { count: RESET_MIN_PASSWORD_LENGTH }));
    }
    if (password !== confirm) return setError(translate('app.login.new_passwords_differ'));
    setError('');
    setLoading(true);
    try {
      const failure = await postAuth('auth/new_password', { email: email.trim(), token, password });
      if (!failure) {
        notify(translate('app.login.new_password_set'), { type: 'success' });
        navigate('/login', { replace: true });
        return;
      }
      if (failure.type === 'PASSWORD_RESET_INVALID') {
        setLinkInvalid(true);
        setError(translate('app.login.reset_link_invalid'));
      } else if (failure.type === 'PASSWORD_RESET_WEAK_PASSWORD') {
        setError(translate('app.login.new_password_too_short', { count: RESET_MIN_PASSWORD_LENGTH }));
      } else {
        setError(translate('app.login.new_password_failed'));
      }
    } catch {
      setError(translate('app.login.server_unreachable'));
    } finally {
      setLoading(false);
    }
  };

  const passwordAdornment = {
    endAdornment: (
      <InputAdornment position="end">
        <IconButton
          size="small"
          onClick={() => setShowPassword(v => !v)}
          edge="end"
          aria-label={showPassword ? translate('app.login.hide_characters') : translate('app.login.show_characters')}
        >
          {showPassword ? <VisibilityOff fontSize="small" /> : <Visibility fontSize="small" />}
        </IconButton>
      </InputAdornment>
    )
  };

  return (
    <PageShell titleKey="app.titles.login">
      <SurfaceCard component="form" onSubmit={handleSubmit} sx={{ pb: 3 }}>
        <Typography component="h1" sx={titleSx}>
          {translate('app.login.set_new_password')}
        </Typography>
        <Typography sx={subtitleSx}>{translate('app.login.set_new_password_subtitle')}</Typography>

        <Typography sx={labelSx}>{translate('app.login.email_address')}</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          type="email"
          value={email}
          onChange={e => setEmail(e.target.value)}
          sx={{ ...fieldSx, mb: 1 }}
          inputProps={{ 'aria-label': translate('app.login.email') }}
          autoComplete="email"
        />

        <Typography sx={labelSx}>{translate('app.login.new_password')}</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          type={showPassword ? 'text' : 'password'}
          value={password}
          onChange={e => setPassword(e.target.value)}
          sx={{ ...fieldSx, mb: 1 }}
          inputProps={{ 'aria-label': translate('app.login.new_password') }}
          autoComplete="new-password"
          InputProps={passwordAdornment}
        />

        <Typography sx={labelSx}>{translate('app.login.repeat_new_password')}</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          type={showPassword ? 'text' : 'password'}
          value={confirm}
          onChange={e => setConfirm(e.target.value)}
          error={!!error}
          helperText={error}
          sx={error ? { ...errorFieldSx, mb: 3 } : { ...fieldSx, mb: 3 }}
          inputProps={{ 'aria-label': translate('app.login.repeat_new_password') }}
          autoComplete="new-password"
        />

        <Button type="submit" variant="contained" disabled={loading} sx={centeredButtonSx}>
          {loading ? <CircularProgress size={18} sx={{ color: '#fff' }} /> : translate('app.login.set_password')}
        </Button>
        <Box sx={{ display: 'flex', justifyContent: 'center', gap: 1 }}>
          {linkInvalid && (
            <>
              <Link to="/login?reset_password=1" style={linkStyle}>
                {translate('app.login.send_new_link')}
              </Link>
              <Typography sx={{ color: colors.muted, fontSize: 14 }}>·</Typography>
            </>
          )}
          <Link to="/login" style={mutedLinkStyle}>
            {translate('app.login.back_to_login')}
          </Link>
        </Box>
      </SurfaceCard>
    </PageShell>
  );
};

// ─── Page entry point ─────────────────────────────────────────────────────────

const LoginPage = () => {
  const [searchParams] = useSearchParams();
  const interactionId = searchParams.get('interaction_id');
  const isSignup = searchParams.get('signup') !== null;
  const redirectTarget = searchParams.get('redirect') || '/network';

  // The reset email links to /login?new_password=true&token=… (SemApps' mail template).
  const resetToken = searchParams.get('token');
  if (searchParams.get('new_password') === 'true' && resetToken) return <NewPasswordForm token={resetToken} />;
  if (searchParams.get('reset_password') !== null) return <ResetRequestForm />;

  if (searchParams.get('enrollment') === '1')
    return (
      <PageShell titleKey="app.titles.signup">
        <SignupConsent resumeInteraction={searchParams.get('resume') === '1'} />
      </PageShell>
    );

  return isSignup ? (
    <SignUpForm
      verifiedTransaction={searchParams.get('verified_signup') === '1'}
      interactionId={interactionId}
      redirectTarget={redirectTarget}
    />
  ) : (
    <LogInForm
      interactionId={interactionId}
      redirectTarget={redirectTarget}
      appHost={interactionId ? searchParams.get('app_host') : null}
    />
  );
};

export default LoginPage;
