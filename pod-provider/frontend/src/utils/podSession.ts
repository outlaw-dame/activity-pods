import { decodeTokenWebId } from '../config/loadUserStorage';

/**
 * The account this browser is signed in to on the Pod's website, or null. Read from the stored sign-in only: the
 * backend checks the token when it is used.
 */
export const readPodSession = (backendUrl: string, now = Date.now()): { token: string; username: string } | null => {
  try {
    const token = window.localStorage.getItem('token');
    const webId = token && decodeTokenWebId(token);
    if (!token || !webId || new URL(webId).origin !== new URL(backendUrl).origin) return null;
    const { exp } = JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    if (typeof exp === 'number' && exp * 1000 <= now) return null;
    const username = new URL(webId).pathname.split('/')[1];
    return username ? { token, username } : null;
  } catch (e) {
    return null;
  }
};
