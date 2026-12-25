'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  scopesFromSpecialRights,
  isSpecialRightScope,
  isOwnerGrantedScope
} = require('../lib/app-block-permissions.mts');

const NS = 'http://activitypods.org/ns/core#';

test('the moderation special rights carry the moderation scopes, compact or expanded', () => {
  assert.deepEqual(scopesFromSpecialRights(['apods:ReadModeration']), ['read:moderation']);
  assert.deepEqual(scopesFromSpecialRights([`${NS}WriteModeration`]), ['write:moderation']);
  assert.deepEqual(
    scopesFromSpecialRights(['apods:ReadInbox', 'apods:WriteModeration', 'apods:WriteBlocks']).sort(),
    ['write:blocks', 'write:moderation']
  );
});

test('only the scopes a special right can carry are looked up on the SAI screen', () => {
  for (const scope of ['read:moderation', 'write:moderation', 'write:blocks', 'write:mutes']) {
    assert.equal(isSpecialRightScope(scope), true, scope);
  }
  for (const scope of ['read:trust', 'write:trust', 'read:feeds', 'apods:ReadModeration', undefined]) {
    assert.equal(isSpecialRightScope(scope), false, String(scope));
  }
});

test('a token scope still counts for moderation: only blocks and mutes need the owner', () => {
  assert.equal(isOwnerGrantedScope('read:moderation'), false);
  assert.equal(isOwnerGrantedScope('write:moderation'), false);
  assert.equal(isOwnerGrantedScope('write:blocks'), true);
});
