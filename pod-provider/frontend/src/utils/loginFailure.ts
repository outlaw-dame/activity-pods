import { saysPodDisabled } from './podDisabled';

/** The Pod accepted the person, but could not hand the sign-in back to the app that asked for it. */
export class LoginNotFinishedError extends Error {
  constructor() {
    super('Provider login could not be completed');
    this.name = 'LoginNotFinishedError';
  }
}

/** The Pod did not check the password, so its answer says nothing about it. */
export class LoginUnavailableError extends Error {
  constructor() {
    super('Provider login unavailable');
    this.name = 'LoginUnavailableError';
  }
}

/**
 * Whether a failed POST /auth/login says that the username or the password is wrong. The backend answers 401 to
 * every failure of its login action, the attempt limit and a short outage included, and only its message differs.
 */
export const saysWrongCredentials = (status: number, answer: unknown): boolean => {
  if (status !== 400 && status !== 401) return false;
  const message = (answer as { message?: unknown } | null | undefined)?.message;
  return typeof message !== 'string' || !/too many requests|unavailable|timed out/i.test(message);
};

/** The message key for a failed sign-in. The password is only called wrong when the Pod said so. */
export const loginFailureMessage = (error: unknown): string => {
  if (saysPodDisabled(error)) return 'app.notification.pod_disabled';
  if (error instanceof LoginNotFinishedError) return 'app.login.login_not_finished';
  // fetch throws a TypeError when it gets no answer, and AbortSignal.timeout a TimeoutError when it takes too long.
  const name = (error as { name?: unknown } | null | undefined)?.name;
  if (
    error instanceof TypeError ||
    error instanceof LoginUnavailableError ||
    name === 'TimeoutError' ||
    name === 'AbortError'
  )
    return 'app.login.login_unreachable';
  return 'app.login.login_invalid';
};
