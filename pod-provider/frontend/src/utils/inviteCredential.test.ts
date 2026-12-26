import { test, expect } from '@jest/globals';
import { findInviteCredential } from './inviteCredential';

const invite = { id: 'https://pod.example/alice/credentials/invite', name: 'Invite Link' };

test('skips credentials with another name, whichever key holds it', () => {
  const others = [
    { id: '1', name: 'Event access' },
    { id: '2', 'schema:name': 'Event access' },
    { id: '3', 'https://schema.org/name': 'Event access' },
    { id: '4' }
  ];
  expect(findInviteCredential(others)).toBeUndefined();
  expect(findInviteCredential([...others, invite])).toBe(invite);
});

test('finds the invite link under each form of the name', () => {
  [
    { 'schema:name': 'Invite Link' },
    { 'https://schema.org/name': 'Invite Link' },
    { 'https://schema.org/name': { '@value': 'Invite Link' } },
    { name: ['Invite Link'] }
  ].forEach(credential => expect(findInviteCredential([credential])).toBe(credential));
});

test('accepts a missing list', () => {
  expect(findInviteCredential(undefined)).toBeUndefined();
});
