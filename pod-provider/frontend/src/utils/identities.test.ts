import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import { listIdentities, mainToken, readIdentities, sessionFor, startSession, switchTo } from './identities';

jest.mock('../config/loadUserStorage', () => ({
  decodeTokenWebId: (token: string) => `https://pod.example/${token.split(' ')[0]}`
}));

const identity = (username: string, main = false) => ({
  webId: `https://pod.example/${username}`,
  username,
  main,
  ownSignIn: main
});
const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<unknown>>();
const answer = (body: unknown, status = 200) => ({ ok: status < 400, status, json: async () => body });
const assign = jest.fn();
const { location } = window;

beforeEach(() => {
  window.localStorage.clear();
  fetchMock.mockReset();
  assign.mockReset();
  (global as any).CONFIG = { BACKEND_URL: 'https://pod.example' };
  (global as any).fetch = fetchMock;
  Object.defineProperty(window, 'location', { configurable: true, value: { assign } });
});
afterEach(() => Object.defineProperty(window, 'location', { configurable: true, value: location }));

describe('switching identities', () => {
  it('keeps the main session beside the other one, and lets it go on the way back', async () => {
    startSession('alice main', 'https://pod.example/alice');
    fetchMock.mockResolvedValue(answer({ token: 'studio switched' }));
    await switchTo(identity('studio'));
    expect(window.localStorage.getItem('token')).toBe('studio switched');
    expect(window.localStorage.getItem('webId')).toBe('https://pod.example/studio');
    expect(mainToken()).toBe('alice main');
    expect(assign).toHaveBeenCalledWith('/network');

    // From one to another, still with the main session.
    fetchMock.mockResolvedValue(answer({ token: 'third switched' }));
    await switchTo(identity('third'));
    expect((fetchMock.mock.calls[1][1].headers as Record<string, string>).Authorization).toBe('Bearer alice main');
    expect(mainToken()).toBe('alice main');

    fetchMock.mockClear();
    await switchTo(identity('alice', true));
    expect(fetchMock).not.toHaveBeenCalled();
    expect(window.localStorage.getItem('token')).toBe('alice main');
    expect(window.localStorage.getItem('mainToken')).toBeNull();
  });

  it('changes nothing when the server refuses, or opens another Pod than asked', async () => {
    startSession('alice main', 'https://pod.example/alice');
    fetchMock.mockResolvedValue(answer({ type: 'IDENTITY_NOT_FOUND' }, 404));
    await expect(switchTo(identity('studio'))).rejects.toMatchObject({ type: 'IDENTITY_NOT_FOUND', status: 404 });
    fetchMock.mockResolvedValue(answer({ token: 'bob switched' }));
    await expect(switchTo(identity('studio'))).rejects.toMatchObject({ type: 'FAILED' });
    expect(window.localStorage.getItem('token')).toBe('alice main');
    expect(assign).not.toHaveBeenCalled();
  });

  it('a new sign-in forgets the earlier main session', async () => {
    window.localStorage.setItem('mainToken', 'alice main');
    startSession('bob main', 'https://pod.example/bob');
    expect(mainToken()).toBe('bob main');
  });

  it('reads nothing when signed out or when the server has no such list, and drops a session that ended', async () => {
    expect(await readIdentities()).toBeNull();
    window.localStorage.setItem('token', 'studio switched');
    window.localStorage.setItem('mainToken', 'alice main');
    fetchMock.mockResolvedValue(answer(null, 503));
    expect(await readIdentities()).toBeNull();
    expect(mainToken()).toBe('alice main');
    fetchMock.mockResolvedValue(answer(null, 401));
    expect(await readIdentities()).toBeNull();
    expect(mainToken()).toBe('studio switched');
  });

  it('needs no request for the main identity itself', async () => {
    expect(await sessionFor('alice main', identity('alice', true))).toBe('alice main');
    fetchMock.mockResolvedValue(answer({ main: true, identities: [] }));
    await expect(listIdentities('alice main')).resolves.toMatchObject({ main: true });
  });
});
