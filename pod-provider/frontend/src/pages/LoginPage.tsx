import { useEffect, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import urlJoin from 'url-join';
import { useLocaleState, useTranslate, useLogin, useNotify } from 'react-admin';
import { useSearchParams, Link, useNavigate } from 'react-router-dom';
import {
  Box,
  Button,
  Chip,
  TextField,
  Typography,
  Paper,
  CircularProgress,
  InputAdornment,
  IconButton
} from '@mui/material';
import ArrowBackIcon from '@mui/icons-material/ArrowBack';
import CheckCircleOutlineIcon from '@mui/icons-material/CheckCircleOutline';
import CancelOutlinedIcon from '@mui/icons-material/CancelOutlined';
import BlockOutlinedIcon from '@mui/icons-material/BlockOutlined';
import Visibility from '@mui/icons-material/Visibility';
import VisibilityOff from '@mui/icons-material/VisibilityOff';
import SignupConsent from './SignupConsent';
import Header from '../common/Header';
import { signInWithPasskey } from '../utils/passkeys';
import { resolveLoginReturn } from './loginNavigationPolicy.mjs';
import { SIGNED_OUT_NOTICE_KEY } from '../utils/signedOutNotice';
import { readPodSession } from '../utils/podSession';

// ─── Shared layout wrapper ────────────────────────────────────────────────────

interface PageShellProps {
  children?: ReactNode;
  titleKey: string;
}

const PageShell = ({ children, titleKey }: PageShellProps) => {
  const translate = useTranslate();
  return (
    <>
      <Header title={titleKey} />
      <Box
        sx={{
          minHeight: '100vh',
          backgroundColor: '#F0EDE8',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center'
        }}
      >
        {/* Top bar */}
        <Box
          sx={{
            width: '100%',
            backgroundColor: 'rgba(255,255,255,0.75)',
            backdropFilter: 'blur(4px)',
            borderBottom: '1px solid rgba(0,0,0,0.07)',
            py: { xs: 1, sm: 1.5 },
            px: { xs: 1.25, sm: 0 },
            display: 'grid',
            gridTemplateColumns: 'auto 1fr auto',
            alignItems: 'center',
            mb: 7
          }}
        >
          <Box sx={{ justifySelf: 'start' }}>
            <Link to="/" style={{ textDecoration: 'none' }}>
              <Button
                variant="text"
                startIcon={<ArrowBackIcon sx={{ fontSize: 16 }} />}
                sx={{ color: '#555', textTransform: 'none', fontSize: 13, minWidth: 0, px: 0.5 }}
              >
                Back
              </Button>
            </Link>
          </Box>
          <Typography
            sx={{
              fontWeight: 600,
              fontSize: { xs: 12, sm: 15 },
              color: '#2D2D2D',
              letterSpacing: 0.2,
              textAlign: 'center',
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              minWidth: 0,
              px: 1
            }}
          >
            Memory ActivityPods
          </Typography>
          <Box sx={{ width: { xs: 8, sm: 24 }, justifySelf: 'end' }} />
        </Box>

        {children}
      </Box>
    </>
  );
};

// ─── Shared field style ───────────────────────────────────────────────────────

const fieldSx = {
  '& .MuiOutlinedInput-root': {
    borderRadius: '10px',
    backgroundColor: '#f7f5f2',
    fontSize: 14,
    '& fieldset': { borderColor: '#e0dbd4' },
    '&:hover fieldset': { borderColor: '#bbb' },
    '&.Mui-focused fieldset': { borderColor: '#5B57E5', borderWidth: 1.5 }
  },
  '& .MuiInputLabel-root': { fontSize: 13 },
  '& .MuiInputLabel-root.Mui-focused': { color: '#5B57E5' }
};

const errorFieldSx = {
  ...fieldSx,
  '& .MuiOutlinedInput-root': {
    ...fieldSx['& .MuiOutlinedInput-root'],
    backgroundColor: '#fff0f0',
    '& fieldset': { borderColor: '#ffbdbd' }
  }
};

const validFieldSx = {
  ...fieldSx,
  '& .MuiOutlinedInput-root': {
    ...fieldSx['& .MuiOutlinedInput-root'],
    '& fieldset': { borderColor: '#4CAF50', borderWidth: 1.5 }
  }
};

// ─── Username shape validator (mirrors backend Stage A) ───────────────────────

function getLocalUsernameError(u: string): string | null {
  if (!u || u.length < 3) return 'Username must be at least 3 characters';
  if (u.length > 30) return 'Username must be at most 30 characters';
  if (!/^[a-z0-9._-]+$/.test(u)) return 'Username may only contain letters, digits, dots, underscores, and hyphens';
  if (/^[._-]/.test(u) || /[._-]$/.test(u)) return 'Username must not start or end with punctuation';
  if (/[._-]{2,}/.test(u)) return 'Username must not contain consecutive punctuation characters';
  if (/^\d+$/.test(u)) return 'Username must not be all numbers';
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
  if (!response.ok) throw new Error('Provider login could not be completed');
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
}

interface SignUpErrors {
  username?: string;
  email?: string;
  password?: string;
  invitationCode?: string;
}

type UsernameStatus = 'idle' | 'checking' | 'available' | 'taken' | 'blocked';

/** A link in a NodeInfo discovery document. */
interface NodeInfoLink {
  rel?: string;
  href?: string;
}

const SignUpForm = ({ onSignup, interactionId, redirectTarget, verifiedTransaction }: SignUpFormProps) => {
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

  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [invitation, setInvitation] = useState('');
  // Invitation-only signup: the provider says so in its NodeInfo metadata.
  const [invitationRequired, setInvitationRequired] = useState(false);
  const [invitationCode, setInvitationCode] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errors, setErrors] = useState<SignUpErrors>({});

  // 'idle' | 'checking' | 'available' | 'taken' | 'blocked'
  const [usernameStatus, setUsernameStatus] = useState<UsernameStatus>('idle');
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const abortRef = useRef<AbortController | null>(null);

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
        if (!controller.signal.aborted) setInvitationRequired(nodeinfo?.metadata?.invitationRequired === true);
      })
      .catch(() => {
        // The server is the final arbiter: it answers SIGNUP_INVITATION_REQUIRED when a code is needed.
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
      setErrors(prev => ({ ...prev, username: localErr }));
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
  }, [username]);

  const validate = () => {
    const errs: SignUpErrors = {};
    const u = username.trim().toLowerCase();
    const usernameErr = getLocalUsernameError(u);
    if (usernameErr) {
      errs.username = usernameErr;
    } else if (usernameStatus === 'taken') {
      errs.username = 'Username already taken';
    } else if (usernameStatus === 'blocked') {
      errs.username = 'Username not available';
    }
    if (!password || password.length < 8) errs.password = 'Password must be at least 8 characters';
    if (invitationRequired && !verifiedTransaction && !invitationCode.trim()) {
      errs.invitationCode = 'An invitation code is required to sign up here';
    } else if (invitationRequired && !verifiedTransaction && /^[0-9A-HJKMNP-TV-Z]{26}$/.test(invitationCode.trim())) {
      // An invitation's id (a 26-character ULID) is shown next to its code, but only the code admits a signup.
      errs.invitationCode = "That's the invitation's id, not its code. Paste the longer code instead.";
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
          notify('Signup verification failed. Check your invitation or request a new one.', { type: 'error' });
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
                  ...(invitationCode.trim() ? { invitationCode: invitationCode.trim() } : {})
                }
          )
        }
      );

      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        const msg = data?.message || data?.error || 'Sign-up failed. Please try again.';
        if (data?.type === 'SIGNUP_INVITATION_REQUIRED' || data?.type === 'SIGNUP_INVITATION_INVALID') {
          setInvitationRequired(true);
          setErrors({ invitationCode: msg });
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
        setErrors({ username: 'Username already taken. Please choose another.' });
        return;
      }

      if (token) localStorage.setItem('token', token);
      if (webId) localStorage.setItem('webId', webId);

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
      <Paper
        elevation={0}
        component="form"
        onSubmit={handleSubmit}
        sx={{
          width: '100%',
          maxWidth: 380,
          borderRadius: '18px',
          p: '32px 36px 28px',
          backgroundColor: '#fff',
          boxShadow: '0 4px 32px rgba(0,0,0,0.08)'
        }}
      >
        <Typography sx={{ fontWeight: 700, fontSize: 26, color: '#1a1a1a', mb: 0.5 }}>Sign-Up</Typography>
        <Typography sx={{ fontSize: 13, color: '#888', mb: 3 }}>Create your personal space.</Typography>

        <Typography sx={{ fontSize: 12, fontWeight: 600, color: '#333', mb: 0.75 }}>Username</Typography>
        <TextField
          fullWidth
          size="small"
          placeholder="username"
          value={username}
          onChange={e => setUsername(e.target.value)}
          error={!!errors.username}
          helperText={errors.username || 'Use only local username (no @), e.g. myname'}
          sx={{
            ...(errors.username ? errorFieldSx : usernameStatus === 'available' ? validFieldSx : fieldSx),
            mb: suggestions.length > 0 ? 0.75 : 2
          }}
          inputProps={{ 'aria-label': 'Username', autoComplete: 'off', spellCheck: false }}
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
            <Typography sx={{ fontSize: 11, color: '#888', mb: 0.75 }}>Try one of these:</Typography>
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
                    cursor: 'pointer',
                    backgroundColor: '#f0effc',
                    color: '#5B57E5',
                    border: '1px solid #d5d3f8',
                    '&:hover': { backgroundColor: '#e0defa' }
                  }}
                />
              ))}
            </Box>
          </Box>
        )}

        <Typography sx={{ fontSize: 12, fontWeight: 600, color: '#333', mb: 0.75 }}>E-Mail</Typography>
        <TextField
          fullWidth
          size="small"
          type="email"
          placeholder="mailadress@gmail.com"
          value={email}
          onChange={e => setEmail(e.target.value)}
          error={!!errors.email}
          helperText={errors.email}
          sx={{ ...fieldSx, mb: 2 }}
          inputProps={{ 'aria-label': 'E-Mail' }}
        />

        <Typography sx={{ fontSize: 12, fontWeight: 600, color: '#333', mb: 0.75 }}>Password</Typography>
        <TextField
          fullWidth
          size="small"
          type={showPassword ? 'text' : 'password'}
          placeholder="••••••••••"
          value={password}
          onChange={e => setPassword(e.target.value)}
          error={!!errors.password}
          helperText={errors.password}
          sx={{ ...fieldSx, mb: 3.5 }}
          inputProps={{ 'aria-label': 'Password' }}
          InputProps={{
            endAdornment: (
              <InputAdornment position="end">
                <IconButton size="small" onClick={() => setShowPassword(v => !v)} edge="end" tabIndex={-1}>
                  {showPassword ? <VisibilityOff fontSize="small" /> : <Visibility fontSize="small" />}
                </IconButton>
              </InputAdornment>
            )
          }}
        />

        {invitationRequired && !verifiedTransaction && (
          <>
            <Typography sx={{ fontSize: 12, fontWeight: 600, color: '#333', mb: 0.75 }}>Invitation code</Typography>
            {/* A plain text field: as a second password field, browsers (Safari's suggested strong password,
                password managers) fill it with the new account's password, and the masked value hides that. */}
            <TextField
              fullWidth
              size="small"
              type="text"
              name="invitation-code"
              placeholder="Invitation code"
              value={invitationCode}
              onChange={e => setInvitationCode(e.target.value)}
              error={!!errors.invitationCode}
              helperText={
                errors.invitationCode || 'This provider is invitation-only. Paste the code its operator gave you.'
              }
              sx={{ ...fieldSx, mb: 2 }}
              inputProps={{
                'aria-label': 'Invitation code',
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
            label="Local signup invitation"
            type="password"
            fullWidth
            autoComplete="off"
            size="small"
            value={invitation}
            onChange={event => setInvitation(event.target.value)}
            helperText="Enter the invitation from your local provider, or leave blank if already verified."
            sx={{ mb: 2 }}
          />
        )}
        <Button
          type="submit"
          fullWidth
          variant="contained"
          disabled={loading}
          sx={{
            backgroundColor: '#5B57E5',
            color: '#fff',
            borderRadius: 50,
            py: 1.25,
            textTransform: 'none',
            fontWeight: 600,
            fontSize: 14,
            mb: 2.5,
            boxShadow: 'none',
            '&:hover': { backgroundColor: '#4a46d4', boxShadow: 'none' }
          }}
        >
          {loading ? <CircularProgress size={20} sx={{ color: '#fff' }} /> : 'Sign-Up'}
        </Button>

        <Typography sx={{ fontSize: 13, color: '#888', textAlign: 'center' }}>
          Have an account already?{' '}
          <Link to={loginHref} style={{ color: '#5B57E5', fontWeight: 600, textDecoration: 'none' }}>
            Log-In
          </Link>
        </Typography>
      </Paper>
    </PageShell>
  );
};

// ─── Log-In form ──────────────────────────────────────────────────────────────

interface LogInFormProps {
  /** Not called: the form navigates once signed in. */
  onLogin?: () => void;
  interactionId: string | null;
  redirectTarget: string;
}

const LogInForm = ({ onLogin, interactionId, redirectTarget }: LogInFormProps) => {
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
      setPasswordError('Please fill in all fields');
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
        if (!response.ok) throw new Error('Provider login failed');
        const { token } = await response.json();
        if (typeof token !== 'string' || !token) throw new Error('Provider credential missing');
        window.location.assign(await finishInteraction(interactionId, token));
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
      setPasswordError('Invalid username/email or password.');
    } finally {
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
      setPasswordError('Please enter your password to continue.');
      setLoading(false);
    }
  };

  const handlePasskey = async () => {
    setPasskeyLoading(true);
    setPasswordError('');
    try {
      const { token, webId } = await signInWithPasskey();
      if (!token || !webId) {
        throw new Error('Passkey sign-in did not return an account token.');
      }

      localStorage.setItem('token', token);
      localStorage.setItem('webId', webId);

      if (interactionId) {
        window.location.assign(await finishInteraction(interactionId, token));
        return;
      }
      const redirectTargetResolved = resolvePostLoginTarget(redirectTarget || '/network');
      window.location.href = redirectTargetResolved.url;
    } catch (err) {
      notify((err as Error).message || 'Passkey sign-in failed.', { type: 'error' });
    } finally {
      setPasskeyLoading(false);
    }
  };

  const instanceHost = CONFIG.BACKEND_URL ? new URL(CONFIG.BACKEND_URL).host : 'yourpod.example.org';

  return (
    <PageShell titleKey="app.titles.login">
      <Paper
        elevation={0}
        component="form"
        onSubmit={handleSubmit}
        sx={{
          width: '100%',
          maxWidth: 380,
          borderRadius: '18px',
          p: '32px 36px 28px',
          backgroundColor: '#fff',
          boxShadow: '0 4px 32px rgba(0,0,0,0.08)'
        }}
      >
        <Typography sx={{ fontWeight: 700, fontSize: 26, color: '#1a1a1a', mb: 0.5 }}>Log-In</Typography>
        <Typography sx={{ fontSize: 13, color: '#888', mb: 3 }}>Create your personal space.</Typography>

        {podSession && (
          <>
            <Button
              type="button"
              fullWidth
              variant="contained"
              onClick={handleContinue}
              disabled={loading || passkeyLoading}
              sx={{ ...primaryButtonSx, mb: 1.5 }}
            >
              Continue as {podSession.username}
            </Button>
            <Typography sx={{ fontSize: 13, color: '#888', mb: 2, textAlign: 'center' }}>
              or use another account
            </Typography>
          </>
        )}

        <Typography sx={{ fontSize: 12, fontWeight: 600, color: '#333', mb: 0.75 }}>
          Username or E-Mail Address
        </Typography>
        <TextField
          fullWidth
          size="small"
          placeholder="username or email"
          value={identifier}
          onChange={e => setIdentifier(e.target.value)}
          sx={{ ...fieldSx, mb: 2 }}
          inputProps={{ 'aria-label': 'Username or E-Mail' }}
          autoComplete="username"
        />

        <Typography sx={{ fontSize: 12, fontWeight: 600, color: '#333', mb: 0.75 }}>Password</Typography>
        <TextField
          fullWidth
          size="small"
          type={showPassword ? 'text' : 'password'}
          placeholder="••••••••••"
          value={password}
          onChange={e => setPassword(e.target.value)}
          error={!!passwordError}
          helperText={passwordError}
          sx={passwordError ? { ...errorFieldSx, mb: 3 } : { ...fieldSx, mb: 3 }}
          inputProps={{ 'aria-label': 'Password' }}
          autoComplete="current-password"
          InputProps={{
            endAdornment: (
              <InputAdornment position="end">
                <IconButton size="small" onClick={() => setShowPassword(v => !v)} edge="end" tabIndex={-1}>
                  {showPassword ? <VisibilityOff fontSize="small" /> : <Visibility fontSize="small" />}
                </IconButton>
              </InputAdornment>
            )
          }}
        />

        <Box sx={{ display: 'flex', gap: 1.5, mb: 2 }}>
          <Button
            fullWidth
            variant="outlined"
            onClick={handlePasskey}
            disabled={loading || passkeyLoading}
            sx={{
              borderColor: '#ddd',
              color: '#555',
              borderRadius: 50,
              textTransform: 'none',
              fontWeight: 500,
              fontSize: 13,
              py: 1.1,
              backgroundColor: '#f5f5f5',
              '&:hover': { backgroundColor: '#eee', borderColor: '#ccc' }
            }}
          >
            {passkeyLoading ? 'Waiting for passkey…' : 'Use Passkey'}
          </Button>
          <Button
            type="submit"
            fullWidth
            variant="contained"
            disabled={loading || passkeyLoading}
            sx={{
              backgroundColor: '#5B57E5',
              color: '#fff',
              borderRadius: 50,
              textTransform: 'none',
              fontWeight: 600,
              fontSize: 13,
              py: 1.1,
              boxShadow: 'none',
              '&:hover': { backgroundColor: '#4a46d4', boxShadow: 'none' }
            }}
          >
            {loading ? <CircularProgress size={18} sx={{ color: '#fff' }} /> : 'Log-In'}
          </Button>
        </Box>

        <Box sx={{ display: 'flex', justifyContent: 'center', gap: 1 }}>
          <Link to="/login?reset_password=1" style={{ color: '#aaa', fontSize: 13, textDecoration: 'none' }}>
            Reset password
          </Link>
          <Typography sx={{ color: '#aaa', fontSize: 13 }}>·</Typography>
          <Link to={signupHref} style={{ color: '#aaa', fontSize: 13, textDecoration: 'none' }}>
            Sign-Up
          </Link>
        </Box>
      </Paper>
    </PageShell>
  );
};

// ─── Password reset ───────────────────────────────────────────────────────────

const primaryButtonSx = {
  backgroundColor: '#5B57E5',
  color: '#fff',
  borderRadius: 50,
  textTransform: 'none',
  fontWeight: 600,
  fontSize: 13,
  py: 1.1,
  boxShadow: 'none',
  '&:hover': { backgroundColor: '#4a46d4', boxShadow: 'none' }
};

const cardSx = {
  width: '100%',
  maxWidth: 380,
  borderRadius: '18px',
  p: '32px 36px 28px',
  backgroundColor: '#fff',
  boxShadow: '0 4px 32px rgba(0,0,0,0.08)'
};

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
  const [email, setEmail] = useState('');
  const [loading, setLoading] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!email.trim().includes('@')) {
      setError('Enter the email address of your account.');
      return;
    }
    setError('');
    setLoading(true);
    try {
      const failure = await postAuth('auth/reset_password', { email: email.trim() });
      if (failure) setError('We could not send the link just now. Try again in a few minutes.');
      else setSent(true);
    } catch {
      setError('We could not reach the server. Check your connection and try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <PageShell titleKey="app.titles.login">
      <Paper elevation={0} component="form" onSubmit={handleSubmit} sx={cardSx}>
        <Typography sx={{ fontWeight: 700, fontSize: 26, color: '#1a1a1a', mb: 0.5 }}>Reset password</Typography>
        {sent ? (
          <Typography sx={{ fontSize: 14, color: '#444', mb: 3 }}>
            If an account uses that address, we have emailed it a link to set a new password. The link works once, for
            one hour.
          </Typography>
        ) : (
          <>
            <Typography sx={{ fontSize: 13, color: '#888', mb: 3 }}>
              We will email you a link to set a new password.
            </Typography>
            <Typography sx={{ fontSize: 12, fontWeight: 600, color: '#333', mb: 0.75 }}>E-Mail Address</Typography>
            <TextField
              fullWidth
              size="small"
              type="email"
              placeholder="you@example.org"
              value={email}
              onChange={e => setEmail(e.target.value)}
              error={!!error}
              helperText={error}
              sx={error ? { ...errorFieldSx, mb: 3 } : { ...fieldSx, mb: 3 }}
              inputProps={{ 'aria-label': 'E-Mail' }}
              autoComplete="email"
            />
            <Button type="submit" fullWidth variant="contained" disabled={loading} sx={{ ...primaryButtonSx, mb: 2 }}>
              {loading ? <CircularProgress size={18} sx={{ color: '#fff' }} /> : 'Email me a link'}
            </Button>
          </>
        )}
        <Box sx={{ display: 'flex', justifyContent: 'center' }}>
          <Link to="/login" style={{ color: '#aaa', fontSize: 13, textDecoration: 'none' }}>
            Back to log-in
          </Link>
        </Box>
      </Paper>
    </PageShell>
  );
};

const NewPasswordForm = ({ token }: { token: string }) => {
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
    if (!email.trim().includes('@')) return setError('Enter the email address of your account.');
    if (password.length < RESET_MIN_PASSWORD_LENGTH) {
      return setError(`The password needs at least ${RESET_MIN_PASSWORD_LENGTH} characters.`);
    }
    if (password !== confirm) return setError('The two passwords are not the same.');
    setError('');
    setLoading(true);
    try {
      const failure = await postAuth('auth/new_password', { email: email.trim(), token, password });
      if (!failure) {
        notify('Your password is set. You can log in now.', { type: 'success' });
        navigate('/login', { replace: true });
        return;
      }
      if (failure.type === 'PASSWORD_RESET_INVALID') {
        setLinkInvalid(true);
        setError('This link is invalid or has expired, or the email address is not the one it was sent to.');
      } else if (failure.type === 'PASSWORD_RESET_WEAK_PASSWORD') {
        setError(`The password needs at least ${RESET_MIN_PASSWORD_LENGTH} characters.`);
      } else {
        setError('We could not set the password just now. Try again in a few minutes.');
      }
    } catch {
      setError('We could not reach the server. Check your connection and try again.');
    } finally {
      setLoading(false);
    }
  };

  const passwordAdornment = {
    endAdornment: (
      <InputAdornment position="end">
        <IconButton size="small" onClick={() => setShowPassword(v => !v)} edge="end" tabIndex={-1}>
          {showPassword ? <VisibilityOff fontSize="small" /> : <Visibility fontSize="small" />}
        </IconButton>
      </InputAdornment>
    )
  };

  return (
    <PageShell titleKey="app.titles.login">
      <Paper elevation={0} component="form" onSubmit={handleSubmit} sx={cardSx}>
        <Typography sx={{ fontWeight: 700, fontSize: 26, color: '#1a1a1a', mb: 0.5 }}>Set a new password</Typography>
        <Typography sx={{ fontSize: 13, color: '#888', mb: 3 }}>Use the email address the link was sent to.</Typography>

        <Typography sx={{ fontSize: 12, fontWeight: 600, color: '#333', mb: 0.75 }}>E-Mail Address</Typography>
        <TextField
          fullWidth
          size="small"
          type="email"
          value={email}
          onChange={e => setEmail(e.target.value)}
          sx={{ ...fieldSx, mb: 2 }}
          inputProps={{ 'aria-label': 'E-Mail' }}
          autoComplete="email"
        />

        <Typography sx={{ fontSize: 12, fontWeight: 600, color: '#333', mb: 0.75 }}>New password</Typography>
        <TextField
          fullWidth
          size="small"
          type={showPassword ? 'text' : 'password'}
          value={password}
          onChange={e => setPassword(e.target.value)}
          sx={{ ...fieldSx, mb: 2 }}
          inputProps={{ 'aria-label': 'New password' }}
          autoComplete="new-password"
          InputProps={passwordAdornment}
        />

        <Typography sx={{ fontSize: 12, fontWeight: 600, color: '#333', mb: 0.75 }}>Repeat the new password</Typography>
        <TextField
          fullWidth
          size="small"
          type={showPassword ? 'text' : 'password'}
          value={confirm}
          onChange={e => setConfirm(e.target.value)}
          error={!!error}
          helperText={error}
          sx={error ? { ...errorFieldSx, mb: 3 } : { ...fieldSx, mb: 3 }}
          inputProps={{ 'aria-label': 'Repeat the new password' }}
          autoComplete="new-password"
        />

        <Button type="submit" fullWidth variant="contained" disabled={loading} sx={{ ...primaryButtonSx, mb: 2 }}>
          {loading ? <CircularProgress size={18} sx={{ color: '#fff' }} /> : 'Set password'}
        </Button>
        <Box sx={{ display: 'flex', justifyContent: 'center', gap: 1 }}>
          {linkInvalid && (
            <>
              <Link to="/login?reset_password=1" style={{ color: '#5B57E5', fontSize: 13, textDecoration: 'none' }}>
                Send a new link
              </Link>
              <Typography sx={{ color: '#aaa', fontSize: 13 }}>·</Typography>
            </>
          )}
          <Link to="/login" style={{ color: '#aaa', fontSize: 13, textDecoration: 'none' }}>
            Back to log-in
          </Link>
        </Box>
      </Paper>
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
    <LogInForm interactionId={interactionId} redirectTarget={redirectTarget} />
  );
};

export default LoginPage;
