/**
 * Bringing an ATProto account (a Bluesky account, say) here (backend: services/core/atproto-move-in.service.mts).
 * The person approves it on their old server's own page: no password of that account is ever typed here.
 */
import urlJoin from 'url-join';

declare const CONFIG: { BACKEND_URL: string };

/** What the ticket of a sign-in at the old server says about the account. */
export interface MovingAccount {
  ticket: string;
  oldHandle: string;
  keepsHandle: boolean;
  emailConfirmed: boolean | null;
}

export type MovePhase = 'none' | 'copying' | 'needs-code' | 'finishing' | 'done' | 'stopped';

export interface MoveStatus {
  phase: MovePhase;
  problem?: string | null;
  handle?: string;
  oldHandle?: string;
  oldServer?: string;
  emailConfirmed?: boolean | null;
  records?: number | null;
  media?: { total: number; gone: number; refused: number; later: number } | null;
  codeRequestedAt?: string | null;
  oldAccountOff?: boolean;
  /** Once done: the address apps ask for. */
  server?: string | null;
}

export class MoveInRequestError extends Error {
  type: string;
  /** Why a step of the move failed, as the backend names it. */
  problem: string | null;

  constructor(message: string, type: string, problem: string | null) {
    super(message);
    this.type = type;
    this.problem = problem;
  }
}

/** The words there are for a problem (app.move_in.problem.*); anything else gets the general ones. */
const PROBLEMS = [
  'sign-in-again',
  'permission-missing',
  'old-server-unavailable',
  'old-server-refused',
  'code-wrong',
  'identity-changed',
  'repository-unusable',
  'unknown-handle',
  'not-approved',
  'start-again',
  'already-here',
  'another-account',
  'too-many-tries',
  'off',
  'busy'
];

export const problemKey = (problem: string | null | undefined): string =>
  `app.move_in.problem.${problem && PROBLEMS.includes(problem) ? problem.replace(/-/g, '_') : 'failed_here'}`;

/** What the backend sends the browser back with, after the #. */
export const readMoveInAnswer = (hash: string): { ticket?: string; error?: string; connected?: boolean } => {
  const answer = new URLSearchParams(hash.replace(/^#/, ''));
  const ticket = answer.get('ticket');
  const error = answer.get('error');
  if (ticket && /^[\w-]{20,100}$/.test(ticket)) return { ticket };
  if (error) return { error };
  return answer.get('connected') === '1' ? { connected: true } : {};
};

/** The first part of the old name, where it can be a username here. */
export const suggestedUsername = (oldHandle: string | undefined): string => {
  const name = (oldHandle || '').split('.')[0] || '';
  return /^(?!\d+$)[a-z0-9](?:-?[a-z0-9]){2,29}$/.test(name) ? name : '';
};

/** Whether the page has to look again by itself: the server is at work. */
export const isWorking = ({ phase, problem }: MoveStatus): boolean =>
  (phase === 'copying' || phase === 'finishing') &&
  !['sign-in-again', 'permission-missing', 'repository-unusable'].includes(problem || '');

const STARTED_KEY = 'move-in-started';
const STARTED_FOR_MS = 2 * 60 * 60 * 1000;

/** This browser started a move: a ticket in a link that someone else sent is not taken. */
export const rememberStart = (now = Date.now()): void => window.localStorage.setItem(STARTED_KEY, String(now));

export const startedHere = (now = Date.now()): boolean => {
  const at = Number(window.localStorage.getItem(STARTED_KEY));
  return at > 0 && now - at < STARTED_FOR_MS;
};

export const startUrl = (handle: string): string =>
  `${urlJoin(CONFIG.BACKEND_URL, 'api/move-in/start')}?${new URLSearchParams({ handle })}`;

async function request<T>(path: string, body?: Record<string, unknown>, signal?: AbortSignal): Promise<T> {
  const token = path.startsWith('api/account-move') ? window.localStorage.getItem('token') : null;
  const response = await fetch(urlJoin(CONFIG.BACKEND_URL, path), {
    method: body ? 'POST' : 'GET',
    cache: 'no-store',
    redirect: 'error',
    signal,
    headers: {
      ...(body ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    ...(body ? { body: JSON.stringify(body) } : {})
  });
  const answer = await response.json().catch(() => null);
  if (!response.ok) {
    const type = String(answer?.type || '');
    const problem =
      answer?.data?.problem ??
      { MOVE_IN_BUSY: 'busy', RATE_LIMITED: 'too-many-tries', MOVE_IN_OFF: 'off', MOVE_IN_TICKET_ENDED: 'start-again' }[
        type
      ] ??
      null;
    throw new MoveInRequestError(String(answer?.message || response.status), type, problem);
  }
  return answer as T;
}

/** Whether accounts can move in here now. False when the server does not say. */
export const moveInOpen = (signal?: AbortSignal): Promise<boolean> =>
  request<{ open?: boolean } | null>('api/move-in', undefined, signal).then(
    answer => answer?.open === true,
    () => false
  );

export const describeTicket = (ticket: string): Promise<Omit<MovingAccount, 'ticket'>> =>
  request('api/move-in/ticket', { ticket });

export const moveApi = {
  status: () => request<MoveStatus>('api/account-move'),
  connect: () => request<{ url: string }>('api/account-move/connect', {}),
  requestCode: () => request<MoveStatus>('api/account-move/code', {}),
  finish: (code: string) => request<MoveStatus>('api/account-move/finish', { code }),
  resume: () => request<MoveStatus>('api/account-move/resume', {}),
  stop: () => request<MoveStatus>('api/account-move/stop', {}),
  turnOffOld: () => request<MoveStatus>('api/account-move/turn-off-old', {})
};
