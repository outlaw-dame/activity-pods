import assert from 'node:assert/strict';
import { test } from 'node:test';
import { resolveLoginReturn } from './loginNavigationPolicy.mjs';

const config = { backendUrl: 'https://pods.example', frontendOrigin: 'https://pods-ui.example' };
test('keeps frontend routes and exact provider OIDC return URLs', () => {
  assert.deepEqual(resolveLoginReturn('/authorize?client_id=https%3A%2F%2Fapp.example', config),
    { mode: 'internal', url: '/authorize?client_id=https%3A%2F%2Fapp.example' });
  assert.deepEqual(resolveLoginReturn('https://pods.example/.oidc/interaction/123', config),
    { mode: 'external', url: 'https://pods.example/.oidc/interaction/123' });
});
test('rejects lookalike hosts, credentials, backslashes and unsafe schemes', () => {
  for (const value of ['https://pods.example.attacker.test/path', 'https://pods.example@attacker.test/',
    '//attacker.test', '/\\attacker.test', 'https://pods.example:444/path',
    'javascript:alert(1)', 'data:text/html,test', 'https://user:pass@pods.example/path',
    '\thttps://pods.example/path', 'https://pods.example/\npath',
    '/safe/..//attacker.test/path', '/safe/%2e%2e//attacker.test/path',
    'https://pods-ui.example//attacker.test/path']) {
    assert.deepEqual(resolveLoginReturn(value, config), { mode: 'internal', url: '/network' }, value);
  }
});

test('sends backend paths to a full page load when the app shares the backend address', () => {
  const shared = { backendUrl: 'https://pods.example/', frontendOrigin: 'https://pods.example' };
  assert.deepEqual(resolveLoginReturn('https://pods.example/.oidc/auth/interaction/123', shared),
    { mode: 'external', url: 'https://pods.example/.oidc/auth/interaction/123' });
  assert.deepEqual(resolveLoginReturn('/.oidc/auth/interaction/123', shared),
    { mode: 'external', url: 'https://pods.example/.oidc/auth/interaction/123' });
  assert.deepEqual(resolveLoginReturn('/authorize?client_id=x', shared), { mode: 'internal', url: '/authorize?client_id=x' });
  assert.deepEqual(resolveLoginReturn('https://pods.example/network/request', shared),
    { mode: 'internal', url: '/network/request' });
  assert.deepEqual(resolveLoginReturn('/', shared), { mode: 'internal', url: '/' });
  assert.deepEqual(resolveLoginReturn('//attacker.test', shared), { mode: 'internal', url: '/network' });
});
