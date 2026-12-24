'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { appModifiedSince } = require('../utils/app-modified-at.mts');

test('the same instant written two ways is no upgrade (Oxigraph drops the milliseconds)', () => {
  assert.equal(appModifiedSince('2026-12-19T12:30:00Z', '2026-12-19T12:30:00.000Z'), false);
  assert.equal(appModifiedSince('2026-12-19T07:30:00-05:00', '2026-12-19T12:30:00.000Z'), false);
  assert.equal(appModifiedSince({ '@value': '2026-12-19T12:30:00Z' }, '2026-12-19T12:30:00.000Z'), false);
  assert.equal(appModifiedSince(['2026-12-19T12:30:00Z'], '2026-12-19T12:30:00.000Z'), false);
});

test('a later date is an upgrade', () => {
  assert.equal(appModifiedSince('2026-12-19T12:30:00Z', '2026-12-22T01:00:00.000Z'), true);
  assert.equal(appModifiedSince('2026-12-19T12:30:00Z', '2026-12-19T12:30:00.001Z'), true);
});

test('values that are not dates keep the text comparison', () => {
  assert.equal(appModifiedSince('v1', 'v1'), false);
  assert.equal(appModifiedSince('v1', 'v2'), true);
  // A date without a time zone is not one instant everywhere: compared as text.
  assert.equal(appModifiedSince('2026-12-19T12:30:00', '2026-12-19T12:30:00.000'), true);
});

test('missing values behave as before', () => {
  assert.equal(appModifiedSince(undefined, undefined), false);
  assert.equal(appModifiedSince(undefined, '2026-12-19T12:30:00Z'), true);
  assert.equal(appModifiedSince('2026-12-19T12:30:00Z', undefined), true);
  assert.equal(appModifiedSince(['a', 'b'], ['a', 'b']), true);
});
