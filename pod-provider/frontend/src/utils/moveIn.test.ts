import { expect, test } from '@jest/globals';
import { isWorking, problemKey, readMoveInAnswer, suggestedUsername } from './moveIn';

test('reads what the old server’s page led back with', () => {
  const ticket = 'a'.repeat(43);
  expect(readMoveInAnswer(`#ticket=${ticket}`)).toEqual({ ticket });
  expect(readMoveInAnswer('#error=not-approved')).toEqual({ error: 'not-approved' });
  expect(readMoveInAnswer('#connected=1')).toEqual({ connected: true });
  expect(readMoveInAnswer('#ticket=<script>')).toEqual({});
  expect(readMoveInAnswer('')).toEqual({});
});

test('has words for every problem', () => {
  expect(problemKey('code-wrong')).toBe('app.move_in.problem.code_wrong');
  expect(problemKey('something new')).toBe('app.move_in.problem.failed_here');
  expect(problemKey(null)).toBe('app.move_in.problem.failed_here');
});

test.each([
  ['alice.bsky.social', 'alice'],
  ['alice-b.example.com', 'alice-b'],
  ['al.example.com', ''],
  ['12345.bsky.social', ''],
  ['did:plc:abc', ''],
  [undefined, '']
])('suggests a username for %s', (handle, username) => {
  expect(suggestedUsername(handle)).toBe(username);
});

test('looks again only while the server is at work', () => {
  expect(isWorking({ phase: 'copying' })).toBe(true);
  expect(isWorking({ phase: 'finishing', problem: 'old-server-unavailable' })).toBe(true);
  expect(isWorking({ phase: 'copying', problem: 'sign-in-again' })).toBe(false);
  expect(isWorking({ phase: 'needs-code' })).toBe(false);
  expect(isWorking({ phase: 'done' })).toBe(false);
});
