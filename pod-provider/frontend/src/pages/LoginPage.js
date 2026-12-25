import { useCallback, useEffect, useRef, useState } from 'react';
import urlJoin from 'url-join';
import { useAuthProvider, useDataProvider, useLocaleState, useTranslate, useLogin, useNotify } from 'react-admin';
import { useSearchParams, Link, useNavigate } from 'react-router-dom';
import { Box, Button, Chip, TextField, Typography, CircularProgress, InputAdornment, IconButton } from '@mui/material';
import { alpha } from '@mui/material/styles';
import KeyIcon from '@mui/icons-material/Key';
import CheckCircleOutlineIcon from '@mui/icons-material/CheckCircleOutline';
import CancelOutlinedIcon from '@mui/icons-material/CancelOutlined';
import BlockOutlinedIcon from '@mui/icons-material/BlockOutlined';
import Visibility from '@mui/icons-material/Visibility';
import VisibilityOff from '@mui/icons-material/VisibilityOff';
import Header from '../common/Header';
import { FooterCard } from '../layout/Sidebar';
import SurfaceCard from '../layout/SurfaceCard';
import Wordmark from '../layout/Wordmark';
import { colors, fieldSx } from '../config/tokens';
import { signInWithPasskey } from '../utils/passkeys';

const BlueskyGlyph = () => (
  <Box component="img" src="/bluesky-logo.svg" alt="" aria-hidden sx={{ width: 16, height: 16 }} />
);

// ─── Shared layout wrapper ────────────────────────────────────────────────────

const PageShell = ({ children, titleKey }) => (
  <>
    <Header title={titleKey} />
    <Box
      component="main"
      sx={{
        minHeight: '100vh',
        boxSizing: 'border-box',
        backgroundColor: colors.page,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        px: 2,
        pt: { xs: 8, sm: '172px' },
        pb: 4
      }}
    >
      <Wordmark component={Link} to="/" sx={{ mb: '32px' }}>
        welcome.
      </Wordmark>
      <Box sx={{ width: '100%', maxWidth: 357, display: 'flex', flexDirection: 'column', gap: 1 }}>
        {children}
        <FooterCard />
      </Box>
    </Box>
  </>
);

// ─── Shared styles ────────────────────────────────────────────────────────────

const labelSx = { fontSize: 14, color: colors.dark50, px: '4px', mb: '4px' };

const linkStyle = { color: colors.dark, fontWeight: 500, textDecoration: 'none' };

const errorFieldSx = {
  ...fieldSx,
  '& .MuiOutlinedInput-root': {
    ...fieldSx['& .MuiOutlinedInput-root'],
    backgroundColor: colors.danger10,
    '& fieldset': { borderColor: colors.danger }
  }
};

const validFieldSx = {
  ...fieldSx,
  '& .MuiOutlinedInput-root': {
    ...fieldSx['& .MuiOutlinedInput-root'],
    '& fieldset': { borderColor: colors.success }
  }
};

// ─── Username shape validator (mirrors backend Stage A) ───────────────────────

function getLocalUsernameError(u) {
  if (!u || u.length < 3) return 'Username must be at least 3 characters';
  if (u.length > 30) return 'Username must be at most 30 characters';
  if (!/^[a-z0-9._-]+$/.test(u)) return 'Username may only contain letters, digits, dots, underscores, and hyphens';
  if (/^[._-]/.test(u) || /[._-]$/.test(u)) return 'Username must not start or end with punctuation';
  if (/[._-]{2,}/.test(u)) return 'Username must not contain consecutive punctuation characters';
  if (/^\d+$/.test(u)) return 'Username must not be all numbers';
  return null;
}

function resolvePostLoginTarget(value) {
  const fallback = { mode: 'internal', url: '/network' };
  const raw = String(value || '').trim();

  if (!raw) return fallback;

  if (raw.startsWith('/') && !raw.startsWith('//') && !raw.includes('://')) {
    return { mode: 'internal', url: raw };
  }

  try {
    const parsed = new URL(raw);

    if (CONFIG.BACKEND_URL && raw.startsWith(CONFIG.BACKEND_URL)) {
      return { mode: 'external', url: raw };
    }

    if (typeof window !== 'undefined' && parsed.origin === window.location.origin) {
      return { mode: 'internal', url: `${parsed.pathname}${parsed.search}${parsed.hash}` || '/network' };
    }
  } catch (_error) {
    return fallback;
  }

  return fallback;
}

// ─── Sign-Up form ─────────────────────────────────────────────────────────────

const SignUpForm = ({ onSignup, interactionId, redirectTarget }) => {
  const [locale] = useLocaleState();
  const translate = useTranslate();
  const dataProvider = useDataProvider();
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
  const [password, setPassword] = useState('');
  const [passwordConfirmation, setPasswordConfirmation] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errors, setErrors] = useState({});

  // 'idle' | 'checking' | 'available' | 'taken' | 'blocked'
  const [usernameStatus, setUsernameStatus] = useState('idle');
  const [suggestions, setSuggestions] = useState([]);
  const abortRef = useRef(null);

  const finishInteraction = useCallback(async () => {
    if (interactionId) {
      await dataProvider.fetch(urlJoin(CONFIG.BACKEND_URL, '.oidc/login-completed'), {
        method: 'POST',
        body: JSON.stringify({ interactionId }),
        headers: new Headers({ 'Content-Type': 'application/json' })
      });
    }
  }, [interactionId, dataProvider]);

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
    const errs = {};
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
    else if (password !== passwordConfirmation) errs.passwordConfirmation = 'Passwords do not match';
    return errs;
  };

  const handleSubmit = async e => {
    e.preventDefault();
    const errs = validate();
    if (Object.keys(errs).length) {
      setErrors(errs);
      return;
    }

    setLoading(true);
    setErrors({});
    try {
      const res = await fetch(urlJoin(CONFIG.BACKEND_URL, 'auth/signup'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, email, password, 'schema:knowsLanguage': locale })
      });

      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        const msg = data?.message || data?.error || 'Sign-up failed. Please try again.';
        if (msg.toLowerCase().includes('username')) setErrors({ username: msg });
        else if (msg.toLowerCase().includes('email')) setErrors({ email: msg });
        else notify(msg, { type: 'error' });
        return;
      }

      const data = await res.json().catch(() => null);
      const { token, webId } = data || {};

      if (!token || !webId) {
        // Backend returns 200+empty body when username is already taken (Moleculer plain-Error quirk)
        setErrors({ username: 'Username already taken. Please choose another.' });
        return;
      }

      if (token) localStorage.setItem('token', token);
      if (webId) localStorage.setItem('webId', webId);

      await finishInteraction();
      const redirectParam = new URLSearchParams(window.location.search).get('redirect') || '/network';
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
        <Typography component="h1" sx={{ fontSize: 20, fontWeight: 500, lineHeight: 1.2 }}>
          Sign-Up
        </Typography>
        <Typography sx={{ fontSize: 14, color: colors.dark50, mb: 3 }}>Create your personal space.</Typography>

        <Typography sx={labelSx}>Username</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          placeholder="username"
          value={username}
          onChange={e => setUsername(e.target.value)}
          error={!!errors.username}
          helperText={errors.username || 'Use only local username (no @), e.g. myname'}
          sx={{
            ...(errors.username ? errorFieldSx : usernameStatus === 'available' ? validFieldSx : fieldSx),
            mb: 1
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
                    cursor: 'pointer'
                  }}
                />
              ))}
            </Box>
          </Box>
        )}

        <Typography sx={labelSx}>E-Mail</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          type="email"
          placeholder="mailadress@gmail.com"
          value={email}
          onChange={e => setEmail(e.target.value)}
          error={!!errors.email}
          helperText={errors.email}
          sx={{ ...fieldSx, mb: 1 }}
          inputProps={{ 'aria-label': 'E-Mail' }}
        />

        <Typography sx={labelSx}>Password</Typography>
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
          sx={{ ...(errors.password ? errorFieldSx : fieldSx), mb: '4px' }}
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
          inputProps={{ 'aria-label': 'Confirm password', autoComplete: 'new-password' }}
        />

        <Button type="submit" variant="contained" disabled={loading} sx={{ display: 'flex', mx: 'auto', mb: 1 }}>
          {loading ? <CircularProgress size={20} sx={{ color: '#fff' }} /> : 'Sign-Up'}
        </Button>

        <Typography sx={{ fontSize: 14, color: colors.dark50, textAlign: 'center' }}>
          Have an account already?{' '}
          <Link to={loginHref} style={linkStyle}>
            Log-In
          </Link>
        </Typography>
      </SurfaceCard>
    </PageShell>
  );
};

// ─── Log-In form ──────────────────────────────────────────────────────────────

const LogInForm = ({ onLogin, interactionId, redirectTarget }) => {
  const login = useLogin();
  const notify = useNotify();
  const dataProvider = useDataProvider();
  const navigate = useNavigate();

  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [passkeyLoading, setPasskeyLoading] = useState(false);
  const [passwordError, setPasswordError] = useState('');

  const normalizeIdentifier = value => {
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

  const resetHref = buildLoginHref({ reset_password: 'true' }, interactionId, redirectTarget);

  const signupHref = `/login?${new URLSearchParams({
    signup: 'true',
    ...(interactionId ? { interaction_id: interactionId } : {}),
    ...(redirectTarget ? { redirect: redirectTarget } : {})
  }).toString()}`;

  const finishInteraction = useCallback(async () => {
    if (interactionId) {
      await dataProvider.fetch(urlJoin(CONFIG.BACKEND_URL, '.oidc/login-completed'), {
        method: 'POST',
        body: JSON.stringify({ interactionId }),
        headers: new Headers({ 'Content-Type': 'application/json' })
      });
    }
  }, [interactionId, dataProvider]);

  const handleSubmit = async (e, options = {}) => {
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
      await login(
        { username: normalizedIdentifier, password },
        redirectTargetResolved.mode === 'internal' ? redirectTargetResolved.url : '/network'
      );
      await finishInteraction();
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

      await finishInteraction();
      const redirectTargetResolved = resolvePostLoginTarget(redirectTarget || '/network');
      window.location.href = redirectTargetResolved.url;
    } catch (err) {
      notify(err.message || 'Passkey sign-in failed.', { type: 'error' });
    } finally {
      setPasskeyLoading(false);
    }
  };

  const instanceHost = CONFIG.BACKEND_URL ? new URL(CONFIG.BACKEND_URL).host : 'yourpod.example.org';

  return (
    <PageShell titleKey="app.titles.login">
      <SurfaceCard component="form" onSubmit={handleSubmit} sx={{ pb: 3 }}>
        <Typography component="h1" sx={{ fontSize: 20, fontWeight: 500, lineHeight: 1.2 }}>
          Log-In
        </Typography>
        <Typography sx={{ fontSize: 14, color: colors.dark50, mb: 3 }}>Join back in where you left off.</Typography>

        <Typography sx={labelSx}>Username or E-Mail</Typography>
        <TextField
          variant="outlined"
          margin="none"
          fullWidth
          size="small"
          placeholder="username or email"
          value={identifier}
          onChange={e => setIdentifier(e.target.value)}
          sx={{ ...fieldSx, mb: 1 }}
          inputProps={{ 'aria-label': 'Username or E-Mail' }}
          autoComplete="username"
        />

        <Typography sx={labelSx}>Password</Typography>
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

        <Link to={resetHref} style={{ color: colors.dark50, fontSize: 14, padding: '0 4px' }}>
          Forgot password?
        </Link>

        <Box sx={{ display: 'flex', justifyContent: 'center', gap: 1, mt: 3, mb: 1 }}>
          <Button
            onClick={handlePasskey}
            disabled={loading || passkeyLoading}
            startIcon={<KeyIcon />}
            sx={{
              px: 1.5,
              color: 'primary.main',
              border: '1px solid',
              borderColor: theme => alpha(theme.palette.primary.main, 0.25),
              backgroundColor: theme => alpha(theme.palette.primary.main, 0.1),
              '&:hover': { backgroundColor: theme => alpha(theme.palette.primary.main, 0.18) }
            }}
          >
            {passkeyLoading ? 'Waiting for passkey…' : 'Use Passkey'}
          </Button>
          <Button type="submit" variant="contained" disabled={loading || passkeyLoading}>
            {loading ? <CircularProgress size={18} sx={{ color: '#fff' }} /> : 'Log-In'}
          </Button>
        </Box>

        <Button
          variant="outlined"
          disabled={loading}
          startIcon={<BlueskyGlyph />}
          onClick={e => handleSubmit(e, { redirectAfterLogin: '/settings/atproto-link' })}
          sx={{
            borderColor: '#1d9bf0',
            color: '#1d9bf0',
            px: 2,
            py: 0.6,
            minWidth: 0,
            mb: 1,
            mx: 'auto',
            display: 'flex',
            backgroundColor: 'rgba(29,155,240,0.08)',
            '&:hover': {
              backgroundColor: 'rgba(29,155,240,0.16)',
              borderColor: '#1d9bf0'
            },
            '& .MuiButton-startIcon': { mr: 0.75 }
          }}
          aria-label="Log in and link Bluesky account"
        >
          bluesky
        </Button>

        <Typography sx={{ fontSize: 12, color: '#6b7280', textAlign: 'center', mb: 2, px: 2 }}>
          Use your MyPod.local username and password on this page. You will enter your Bluesky credentials on the next
          screen.
        </Typography>

        <Typography sx={{ fontSize: 14, color: colors.dark50, textAlign: 'center' }}>
          New here?{' '}
          <Link to={signupHref} style={linkStyle}>
            Sign-Up
          </Link>
        </Typography>
      </SurfaceCard>
    </PageShell>
  );
};

// ─── Password reset ───────────────────────────────────────────────────────────

const buildLoginHref = (params, interactionId, redirectTarget) => {
  const query = new URLSearchParams({
    ...params,
    ...(interactionId ? { interaction_id: interactionId } : {}),
    ...(redirectTarget ? { redirect: redirectTarget } : {})
  }).toString();
  return query ? `/login?${query}` : '/login';
};

const PasswordFormShell = ({ title, helper, loginHref, onSubmit, children }) => {
  const translate = useTranslate();
  return (
    <PageShell titleKey="app.titles.login">
      <SurfaceCard component="form" onSubmit={onSubmit} sx={{ pb: 3 }}>
        <Typography component="h1" sx={{ fontSize: 20, fontWeight: 500, lineHeight: 1.2 }}>
          {translate(title)}
        </Typography>
        <Typography sx={{ fontSize: 14, lineHeight: 1.4, color: colors.dark50, mb: 3 }}>{translate(helper)}</Typography>
        {children}
        <Typography sx={{ fontSize: 14, textAlign: 'center' }}>
          <Link to={loginHref} style={linkStyle}>
            {translate('auth.action.login')}
          </Link>
        </Typography>
      </SurfaceCard>
    </PageShell>
  );
};

/** Asks for an e-mail with a link to choose a new password. */
const ResetPasswordForm = ({ interactionId, redirectTarget }) => {
  const translate = useTranslate();
  const notify = useNotify();
  const authProvider = useAuthProvider();
  const [email, setEmail] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async e => {
    e.preventDefault();
    setLoading(true);
    try {
      await authProvider.resetPassword({ email });
      notify('auth.notification.reset_password_submitted', { type: 'success' });
    } catch (err) {
      notify(err.message || 'auth.notification.reset_password_error', { type: 'error' });
    } finally {
      setLoading(false);
    }
  };

  return (
    <PasswordFormShell
      title="auth.action.reset_password"
      helper="auth.helper.reset_password"
      loginHref={buildLoginHref({}, interactionId, redirectTarget)}
      onSubmit={handleSubmit}
    >
      <Typography sx={labelSx}>{translate('auth.input.email')}</Typography>
      <TextField
        variant="outlined"
        margin="none"
        fullWidth
        required
        size="small"
        type="email"
        value={email}
        onChange={e => setEmail(e.target.value)}
        sx={{ ...fieldSx, mb: 3 }}
        inputProps={{ 'aria-label': translate('auth.input.email') }}
        autoComplete="email"
      />
      <Button type="submit" variant="contained" disabled={loading} sx={{ display: 'flex', mx: 'auto', mb: 1 }}>
        {translate('auth.action.submit')}
      </Button>
    </PasswordFormShell>
  );
};

/** Opened from the link of the reset e-mail, which holds the token. */
const NewPasswordForm = ({ token, interactionId, redirectTarget }) => {
  const translate = useTranslate();
  const notify = useNotify();
  const navigate = useNavigate();
  const authProvider = useAuthProvider();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [error, setError] = useState({});
  const [loading, setLoading] = useState(false);
  const loginHref = buildLoginHref({}, interactionId, redirectTarget);

  const handleSubmit = async e => {
    e.preventDefault();
    if (password.length < 8) return setError({ password: 'Password must be at least 8 characters' });
    if (password !== confirmation) return setError({ confirmation: 'Passwords do not match' });

    setError({});
    setLoading(true);
    try {
      await authProvider.setNewPassword({ email, token, password });
      notify('auth.notification.password_changed', { type: 'success' });
      navigate(loginHref, { replace: true });
    } catch (err) {
      notify(err.message || 'auth.notification.new_password_error', { type: 'error' });
    } finally {
      setLoading(false);
    }
  };

  const fields = [
    { key: 'email', type: 'email', value: email, onChange: setEmail, autoComplete: 'email' },
    { key: 'password', type: 'password', value: password, onChange: setPassword, label: 'new_password' },
    {
      key: 'confirmation',
      type: 'password',
      value: confirmation,
      onChange: setConfirmation,
      label: 'confirm_new_password'
    }
  ];

  return (
    <PasswordFormShell
      title="auth.action.set_new_password"
      helper="auth.helper.set_new_password"
      loginHref={loginHref}
      onSubmit={handleSubmit}
    >
      {fields.map(({ key, label = key, onChange, autoComplete = 'new-password', ...field }) => (
        <Box key={key} sx={{ mb: 1 }}>
          <Typography sx={labelSx}>{translate(`auth.input.${label}`)}</Typography>
          <TextField
            {...field}
            variant="outlined"
            margin="none"
            fullWidth
            required
            size="small"
            onChange={e => onChange(e.target.value)}
            error={!!error[key]}
            helperText={error[key]}
            sx={error[key] ? errorFieldSx : fieldSx}
            inputProps={{ 'aria-label': translate(`auth.input.${label}`) }}
            autoComplete={autoComplete}
          />
        </Box>
      ))}
      <Button type="submit" variant="contained" disabled={loading} sx={{ display: 'flex', mx: 'auto', mt: 3, mb: 1 }}>
        {translate('auth.action.submit')}
      </Button>
    </PasswordFormShell>
  );
};

// ─── Page entry point ─────────────────────────────────────────────────────────

const LoginPage = () => {
  const [searchParams] = useSearchParams();
  const interactionId = searchParams.get('interaction_id');
  const isSignup = searchParams.get('signup') !== null;
  const redirectTarget = searchParams.get('redirect') || '/network';

  // The reset e-mail links to /login?new_password=true&token=...
  if (searchParams.has('new_password')) {
    return (
      <NewPasswordForm
        token={searchParams.get('token')}
        interactionId={interactionId}
        redirectTarget={redirectTarget}
      />
    );
  }
  if (searchParams.has('reset_password')) {
    return <ResetPasswordForm interactionId={interactionId} redirectTarget={redirectTarget} />;
  }

  return isSignup ? (
    <SignUpForm interactionId={interactionId} redirectTarget={redirectTarget} />
  ) : (
    <LogInForm interactionId={interactionId} redirectTarget={redirectTarget} />
  );
};

export default LoginPage;
