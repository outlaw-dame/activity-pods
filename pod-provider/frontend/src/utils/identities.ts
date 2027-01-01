/**
 * Several identities under one sign-in, on the Pod's own pages (backend: services/login-identities.service.mts).
 *
 * The browser keeps the session of the identity on screen as `token`, as always. Only the main identity's session can
 * open the others, so while another one is on screen the main one's is kept beside it, to switch and to go back.
 */
import urlJoin from 'url-join';
import { decodeTokenWebId } from '../config/loadUserStorage';

const MAIN_TOKEN = 'mainToken';

export interface Identity {
  webId: string;
  username: string;
  main: boolean;
  /** Whether it has an email and password of its own. */
  ownSignIn: boolean;
}
export interface Identities {
  /** Whether the session that asked is the main one's. */
  main: boolean;
  ownSignIn: boolean;
  /** How many one sign-in may open, the main one included. */
  most: number;
  identities: Identity[];
}
export class IdentityError extends Error {
  constructor(
    readonly type: string,
    readonly status: number
  ) {
    super(type);
  }
}

const read = (key: string) => {
  try {
    return window.localStorage.getItem(key);
  } catch (_error) {
    return null;
  }
};

async function request<T>(token: string, path = '', body?: object): Promise<T> {
  const response = await fetch(urlJoin(CONFIG.BACKEND_URL, 'api/identities', path), {
    method: body ? 'POST' : 'GET',
    cache: 'no-store',
    redirect: 'error',
    headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {})
  });
  const answer = await response.json().catch(() => null);
  if (!response.ok) throw new IdentityError(String(answer?.type || 'FAILED'), response.status);
  return answer as T;
}

/** The main identity's session if it is kept, else the one on screen. */
export const mainToken = () => read(MAIN_TOKEN) || read('token');
export const hasMainSession = () => Boolean(read(MAIN_TOKEN));

/** A new sign-in: whatever was kept of an earlier one is over. */
export const startSession = (token: string, webId: string) => {
  window.localStorage.removeItem(MAIN_TOKEN);
  window.localStorage.setItem('token', token);
  window.localStorage.setItem('webId', webId);
};
export const forgetMainSession = () => {
  try {
    window.localStorage.removeItem(MAIN_TOKEN);
  } catch (_error) {
    // Nothing was kept then.
  }
};

export const listIdentities = (token: string) => request<Identities>(token);

/** The identities of whoever is signed in here; null when the server keeps one for each sign-in, or can't say. */
export async function readIdentities(): Promise<Identities | null> {
  const token = mainToken();
  if (!token) return null;
  try {
    return await listIdentities(token);
  } catch (error) {
    // The main session has ended, and the one on screen with it; it finds that out by itself.
    if (hasMainSession() && (error as IdentityError).status === 401) forgetMainSession();
    return null;
  }
}

/** A session for one of the identities, given the main one's. */
export const sessionFor = async (main: string, identity: Pick<Identity, 'webId' | 'main'>) =>
  identity.main ? main : (await request<{ token: string }>(main, 'switch', { webId: identity.webId })).token;

/** Puts another identity on screen. The pages are loaded anew, so nothing of the earlier one stays in them. */
export async function switchTo(identity: Pick<Identity, 'webId' | 'main'>, to = '/network') {
  const main = mainToken();
  if (!main) throw new IdentityError('AUTH_REQUIRED', 401);
  const token = await sessionFor(main, identity);
  if (decodeTokenWebId(token) !== identity.webId) throw new IdentityError('FAILED', 500);
  startSession(token, identity.webId);
  if (!identity.main) window.localStorage.setItem(MAIN_TOKEN, main);
  window.location.assign(to);
}

export const addIdentity = (username: string, language?: string) =>
  request<{ webId: string; username: string }>(mainToken()!, '', { username, ...(language ? { language } : {}) });

/** Brings in a Pod that exists, by signing in to it once. */
export async function bringIdentity(username: string, password: string) {
  const response = await fetch(urlJoin(CONFIG.BACKEND_URL, 'auth/login'), {
    method: 'POST',
    cache: 'no-store',
    redirect: 'error',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: username.trim().replace(/^@/, ''), password })
  });
  const answer = await response.json().catch(() => null);
  if (!response.ok || typeof answer?.token !== 'string')
    throw new IdentityError('IDENTITY_NOT_PROVEN', response.status);
  return request<{ webId: string; username: string }>(mainToken()!, 'bring', { token: answer.token });
}

export const separateIdentity = (webId: string, own?: { email: string; password: string }) =>
  request<{ webId: string }>(mainToken()!, 'separate', { webId, ...own });
