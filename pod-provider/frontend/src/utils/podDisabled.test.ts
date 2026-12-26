import { expect, test } from '@jest/globals';
import { PodDisabledError, saysPodDisabled } from './podDisabled';

test('recognises the answer of a disabled Pod, and nothing else', () => {
  expect(saysPodDisabled({ message: 'This Pod has been disabled by its provider', code: 401 })).toBe(true);
  expect(saysPodDisabled(new PodDisabledError())).toBe(true);
  expect(saysPodDisabled(new Error('account.not-found'))).toBe(false);
  [undefined, null, {}, { message: 401 }, 'This Pod'].forEach(value => expect(saysPodDisabled(value)).toBe(false));
});
