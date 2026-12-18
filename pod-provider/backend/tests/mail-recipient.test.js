'use strict';

const { isUndeliverableEmail } = require('../utils/mail-recipient.mts');

describe('reserved test mail addresses', () => {
  test.each([
    'oxload1@example.invalid',
    'a@pod.test',
    'a@host.example',
    'a@localhost',
    'a@printer.local',
    'a@example.com',
    'a@mail.example.org',
    'a@EXAMPLE.NET.',
    'no-at-sign',
    '@nodomain.net',
    '',
    undefined
  ])('%p never receives mail', address => {
    expect(isUndeliverableEmail(address)).toBe(true);
  });

  test.each(['someone@passmail.net', 'a@mail.damonoutlaw.xyz', 'a@example.com.au', 'a@testing.org', 'a@invalid.io'])(
    '%p is a real address',
    address => {
      expect(isUndeliverableEmail(address)).toBe(false);
    }
  );
});
