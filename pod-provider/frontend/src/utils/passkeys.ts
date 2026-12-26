import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON
} from '@simplewebauthn/browser';
import urlJoin from 'url-join';

const passkeyBaseUrl = urlJoin(CONFIG.BACKEND_URL, 'auth/passkeys');

const defaultHeaders = {
  Accept: 'application/json',
  'Content-Type': 'application/json'
};

/** A passkey as the account lists it (services/passkeys-api.service.mts). */
export interface PasskeySummary {
  credentialId: string;
  createdAt: string;
  updatedAt?: string;
  lastUsedAt?: string;
  transports?: string[];
  deviceType?: string;
  backedUp?: boolean;
}

/** The account a passkey signed in to. */
export interface PasskeySignIn {
  ok?: boolean;
  token: string;
  webId: string;
}

/** An Error with the user-facing message and, when the server sent them, its code and HTTP status. */
export type PasskeyError = Error & { code?: string; status?: number };

/** The options the browser needs for a passkey request, with the ticket the verify request sends back. */
interface OptionsPayload<Options> {
  options: Options;
  ticket: string;
}

const REQUEST_TIMEOUT_MS = 12000;
const RETRY_ATTEMPTS = 2;

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

const jitterDelayMs = (attempt: number) => {
  const cap = Math.min(1600, 250 * 2 ** attempt);
  return Math.floor(Math.random() * cap);
};

const ensureSupported = () => {
  if (typeof window === 'undefined' || typeof window.PublicKeyCredential === 'undefined') {
    throw new Error('Passkeys are not supported in this browser.');
  }
};

const ensureToken = (token: unknown): string => {
  if (typeof token !== 'string' || token.trim().length === 0) {
    throw new Error('Authentication token is missing. Please sign in again.');
  }
  return token.trim();
};

const ensureCredentialId = (credentialId: unknown): string => {
  if (typeof credentialId !== 'string' || credentialId.length === 0 || credentialId.length > 2048) {
    throw new Error('Invalid passkey identifier.');
  }
  return credentialId;
};

// Messages for the error codes the passkey API answers with (services/passkeys-api.service.mts).
const CODE_MESSAGES: Record<string, string | undefined> = {
  PASSKEY_REAUTH_REQUIRED: 'For your safety, sign in again before adding or removing a passkey.',
  PASSKEY_LIMIT_REACHED: 'This account already has the most passkeys it can hold. Remove one first.',
  PASSKEY_ALREADY_REGISTERED: 'This passkey is already registered.',
  PASSKEY_TICKET_EXPIRED: 'The passkey request expired. Please try again.',
  PASSKEYS_UNAVAILABLE: 'Passkeys are unavailable right now. Try again shortly, or sign in with your password.',
  RATE_LIMITED: 'Too many passkey attempts. Please wait a few minutes and try again.'
};

// What a request can fail with: an Error made here, a WebAuthn DOMException or a fetch TypeError.
const normalizeErrorMessage = (error: PasskeyError | null | undefined) => {
  if (error?.code && CODE_MESSAGES[error.code]) return CODE_MESSAGES[error.code];
  const name = String(error?.name || '');
  if (name === 'NotAllowedError') return 'Passkey request was cancelled or timed out.';
  if (name === 'InvalidStateError') return 'This passkey is already registered on this account.';
  if (name === 'AbortError') return 'Passkey request timed out. Please try again.';
  if (name === 'SecurityError') return 'Passkey is unavailable in this browser context.';
  return error?.message || 'Passkey request failed.';
};

const shouldRetry = (status: number, error: PasskeyError | null | undefined) => {
  if (status === 408 || status === 425 || status === 429 || status >= 500) return true;
  if (!status && error) {
    const message = String(error.message || '').toLowerCase();
    return message.includes('network') || message.includes('timeout') || message.includes('fetch');
  }
  return false;
};

const fetchWithTimeout = async (url: string, options: RequestInit = {}) => {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    return await fetch(url, {
      ...options,
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'same-origin',
      signal: controller.signal
    });
  } finally {
    clearTimeout(timeoutId);
  }
};

// A verify request uses up its one-time challenge, so it is sent once (retry: false): a second try could only fail.
const requestWithRetry = async (
  path: string,
  options: RequestInit = {},
  { retry = true }: { retry?: boolean } = {}
): Promise<Response> => {
  let lastError: unknown = null;
  const attempts = retry ? RETRY_ATTEMPTS : 0;

  for (let attempt = 0; attempt <= attempts; attempt++) {
    try {
      const response = await fetchWithTimeout(urlJoin(passkeyBaseUrl, path), options);
      if (!response.ok) {
        const body = await response.json().catch(() => ({}));
        const error: PasskeyError = new Error(`Passkey request failed with status ${response.status}`);
        error.status = response.status;
        if (typeof body?.type === 'string') error.code = body.type;
        throw error;
      }
      return response;
    } catch (caught) {
      const error = caught as PasskeyError | null | undefined;
      lastError = error;
      const status = Number(error?.status);
      const isLast = attempt === attempts;
      if (isLast || !shouldRetry(status, error)) throw error;
      await sleep(jitterDelayMs(attempt));
    }
  }

  throw lastError;
};

/** An Error with the user-facing message and, when the server sent one, its code. */
const passkeyError = (caught: unknown): PasskeyError => {
  const error = caught as PasskeyError | null | undefined;
  const wrapped: PasskeyError = new Error(normalizeErrorMessage(error));
  if (error?.code) wrapped.code = error.code;
  if (error?.status) wrapped.status = error.status;
  return wrapped;
};

// The API's JSON (services/passkeys-api.service.mts), or {} when the body is not JSON.
const readJson = async <T = unknown>(response: Response): Promise<T> => {
  const data = await response.json().catch(() => ({}));
  return data;
};

const authHeaders = (token: unknown) => ({
  ...defaultHeaders,
  Authorization: `Bearer ${ensureToken(token)}`
});

const ensureOptionsPayload = <Options>(answer: unknown): OptionsPayload<Options> => {
  const payload = answer as Partial<OptionsPayload<Options>> | null | undefined;
  if (!payload || typeof payload !== 'object' || !payload.options || !payload.ticket) {
    throw new Error('Server did not return valid passkey options.');
  }
  return payload as OptionsPayload<Options>;
};

const ensureAuthResult = (answer: unknown): PasskeySignIn => {
  const payload = answer as Partial<PasskeySignIn> | null | undefined;
  if (
    !payload ||
    typeof payload !== 'object' ||
    typeof payload.token !== 'string' ||
    typeof payload.webId !== 'string'
  ) {
    throw new Error('Passkey sign-in did not return account credentials.');
  }
  return payload as PasskeySignIn;
};

export const signInWithPasskey = async () => {
  ensureSupported();

  try {
    const optionsResponse = await requestWithRetry('authentication/options', {
      method: 'POST',
      headers: defaultHeaders,
      body: JSON.stringify({})
    });
    const { options, ticket } = ensureOptionsPayload<PublicKeyCredentialRequestOptionsJSON>(
      await readJson(optionsResponse)
    );
    const response = await startAuthentication({ optionsJSON: options });

    const verifyResponse = await requestWithRetry(
      'authentication/verify',
      {
        method: 'POST',
        headers: defaultHeaders,
        body: JSON.stringify({ response, ticket })
      },
      { retry: false }
    );

    return ensureAuthResult(await readJson(verifyResponse));
  } catch (error) {
    throw passkeyError(error);
  }
};

export const registerPasskey = async (token: string) => {
  ensureSupported();

  try {
    const optionsResponse = await requestWithRetry('registration/options', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({})
    });
    const { options, ticket } = ensureOptionsPayload<PublicKeyCredentialCreationOptionsJSON>(
      await readJson(optionsResponse)
    );
    const response = await startRegistration({ optionsJSON: options });

    const verifyResponse = await requestWithRetry(
      'registration/verify',
      {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ response, ticket })
      },
      { retry: false }
    );

    return readJson<{ ok: boolean; credentialId: string; createdAt: string }>(verifyResponse);
  } catch (error) {
    throw passkeyError(error);
  }
};

export const listPasskeys = async (token: string) => {
  try {
    const response = await requestWithRetry('credentials', {
      method: 'GET',
      headers: authHeaders(token)
    });
    return readJson<PasskeySummary[]>(response);
  } catch (error) {
    throw passkeyError(error);
  }
};

export const deletePasskey = async (token: string, credentialId: string) => {
  try {
    const response = await requestWithRetry(
      `credentials/${encodeURIComponent(ensureCredentialId(credentialId))}`,
      {
        method: 'DELETE',
        headers: authHeaders(token)
      },
      { retry: false }
    );
    return readJson<{ ok: boolean }>(response);
  } catch (error) {
    throw passkeyError(error);
  }
};
