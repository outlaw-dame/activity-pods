import { describe, it, expect, jest, beforeEach } from '@jest/globals';
import { readPodSession } from './podSession';

jest.mock('../config/loadUserStorage', () => ({
  decodeTokenWebId: (token: string) => JSON.parse(atob(token.split('.')[1])).webId
}));

const POD = 'https://pod.example/';
const token = (payload: object) => `h.${btoa(JSON.stringify(payload))}.s`;

describe('readPodSession', () => {
  beforeEach(() => window.localStorage.clear());

  it('names the signed-in account', () => {
    const value = token({ webId: 'https://pod.example/testr2' });
    window.localStorage.setItem('token', value);
    expect(readPodSession(POD)).toEqual({ token: value, username: 'testr2' });
  });

  it('returns null when signed out, expired, unreadable or signed in elsewhere', () => {
    expect(readPodSession(POD)).toBeNull();
    window.localStorage.setItem('token', token({ webId: 'https://pod.example/testr2', exp: 100 }));
    expect(readPodSession(POD, 100_001)).toBeNull();
    window.localStorage.setItem('token', 'broken');
    expect(readPodSession(POD)).toBeNull();
    window.localStorage.setItem('token', token({ webId: 'https://other.example/testr2' }));
    expect(readPodSession(POD)).toBeNull();
  });
});
