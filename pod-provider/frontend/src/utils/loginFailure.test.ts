import { expect, test } from '@jest/globals';
import { PodDisabledError } from './podDisabled';
import {
  LoginNotFinishedError,
  LoginUnavailableError,
  loginFailureMessage,
  saysWrongCredentials
} from './loginFailure';

test('calls the password wrong only when the Pod said so', () => {
  expect(loginFailureMessage(new Error('Provider login failed'))).toBe('app.login.login_invalid');
  expect(loginFailureMessage(new LoginNotFinishedError())).toBe('app.login.login_not_finished');
  expect(loginFailureMessage(new PodDisabledError())).toBe('app.notification.pod_disabled');
  const timeout = Object.assign(new Error('signal timed out'), { name: 'TimeoutError' });
  [new TypeError('Failed to fetch'), timeout, new LoginUnavailableError()].forEach(error =>
    expect(loginFailureMessage(error)).toBe('app.login.login_unreachable')
  );
});

test('tells a refused password from an attempt limit or an outage', () => {
  expect(saysWrongCredentials(401, { message: 'account.not-found' })).toBe(true);
  expect(saysWrongCredentials(401, null)).toBe(true);
  expect(saysWrongCredentials(401, { message: 'Too many requests, please try again later' })).toBe(false);
  expect(saysWrongCredentials(401, { message: 'This Pod is unavailable right now; try again in a few minutes' })).toBe(
    false
  );
  [429, 500, 502, 503].forEach(status => expect(saysWrongCredentials(status, null)).toBe(false));
});
