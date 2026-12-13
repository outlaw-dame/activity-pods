import urlJoin from 'url-join';

// App passwords let ATProto apps that sign in with a password use this account without the real password
// (backend: services/app-passwords-api.service.mts).
const baseUrl = urlJoin(CONFIG.BACKEND_URL, 'auth/app-passwords');

const CODE_MESSAGES = {
  APP_PASSWORD_REAUTH_REQUIRED: 'For your safety, sign in again before adding an app password.',
  APP_PASSWORD_LIMIT_REACHED: 'This account already has the most app passwords it can hold. Remove one first.',
  APP_PASSWORD_NAME_TAKEN: 'An app password with this name already exists.',
  APP_PASSWORD_INVALID_NAME: 'Give the app password a name of 1 to 64 characters.',
  APP_PASSWORD_NOT_FOUND: 'This app password no longer exists.',
  ATPROTO_SESSIONS_UNAVAILABLE: 'Apps could not be signed out right now. Try again in a few minutes.',
  RATE_LIMITED: 'Too many changes. Please wait a few minutes and try again.'
};

const request = async (path, token, options = {}) => {
  const response = await fetch(path ? urlJoin(baseUrl, path) : baseUrl, {
    ...options,
    headers: {
      Accept: 'application/json',
      Authorization: `Bearer ${token}`,
      ...(options.body ? { 'Content-Type': 'application/json' } : {})
    },
    signal: AbortSignal.timeout(15000)
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const code = typeof body?.type === 'string' ? body.type : undefined;
    const error = new Error(CODE_MESSAGES[code] || 'App password request failed. Please try again.');
    error.code = code;
    error.status = response.status;
    throw error;
  }
  return body;
};

export const listAppPasswords = token => request('', token, { method: 'GET' });

export const createAppPassword = (token, name) =>
  request('', token, { method: 'POST', body: JSON.stringify({ name }) });

export const deleteAppPassword = (token, id) => request(encodeURIComponent(id), token, { method: 'DELETE' });
