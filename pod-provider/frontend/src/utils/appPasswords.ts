import urlJoin from 'url-join';

// App passwords let ATProto apps that sign in with a password use this account without the real password
// (backend: services/app-passwords-api.service.mts).
const baseUrl = urlJoin(CONFIG.BACKEND_URL, 'auth/app-passwords');

/** An app password as the account lists it (the password itself is shown once, when it is made). */
export interface AppPasswordSummary {
  id: string;
  name: string;
  createdAt: string;
  /** Set when a removal did not finish; it can be removed again. */
  removing?: boolean;
}

/** A new app password, with the password the app signs in with. */
export interface CreatedAppPassword {
  id: string;
  name: string;
  createdAt: string;
  password: string;
}

/** An Error from the app password API, with the code and HTTP status the server answered with. */
export type AppPasswordError = Error & { code?: string; status?: number };

const CODE_MESSAGES: Record<string, string | undefined> = {
  APP_PASSWORD_REAUTH_REQUIRED: 'For your safety, sign in again before adding an app password.',
  APP_PASSWORD_LIMIT_REACHED: 'This account already has the most app passwords it can hold. Remove one first.',
  APP_PASSWORD_NAME_TAKEN: 'An app password with this name already exists.',
  APP_PASSWORD_INVALID_NAME: 'Give the app password a name of 1 to 64 characters.',
  APP_PASSWORD_NOT_FOUND: 'This app password no longer exists.',
  ATPROTO_SESSIONS_UNAVAILABLE: 'Apps could not be signed out right now. Try again in a few minutes.',
  RATE_LIMITED: 'Too many changes. Please wait a few minutes and try again.'
};

// The answer is the API's JSON (services/app-passwords-api.service.mts), or {} when the body is not JSON.
const request = async <T>(path: string, token: string, options: RequestInit = {}): Promise<T> => {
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
    const error: AppPasswordError = new Error(
      (code && CODE_MESSAGES[code]) || 'App password request failed. Please try again.'
    );
    error.code = code;
    error.status = response.status;
    throw error;
  }
  return body;
};

export const listAppPasswords = (token: string) => request<AppPasswordSummary[]>('', token, { method: 'GET' });

export const createAppPassword = (token: string, name: string) =>
  request<CreatedAppPassword>('', token, { method: 'POST', body: JSON.stringify({ name }) });

export const deleteAppPassword = (token: string, id: string) =>
  request<{ ok: boolean }>(encodeURIComponent(id), token, { method: 'DELETE' });
