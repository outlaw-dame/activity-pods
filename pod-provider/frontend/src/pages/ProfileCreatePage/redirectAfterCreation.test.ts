import { expect, test } from '@jest/globals';
import { redirectAfterCreation } from './redirectAfterCreation';

const options = { backendUrl: 'https://pod.example', frontendOrigin: 'https://app.example' };

test('keeps app pages and backend addresses', () => {
  expect(redirectAfterCreation('/network?a=1', options)).toBe('/network?a=1');
  expect(redirectAfterCreation('https://pod.example/.oidc/auth/abc', options)).toBe(
    'https://pod.example/.oidc/auth/abc'
  );
  expect(redirectAfterCreation(null, options)).toBe('/');
});

test.each([
  'https://pod.example.evil.example/',
  'https://pod.example@evil.example/',
  '//evil.example',
  '/\\evil.example',
  'javascript:alert(1)'
])('does not leave for %s', value => {
  expect(redirectAfterCreation(value, options)).toBe('/network');
});
