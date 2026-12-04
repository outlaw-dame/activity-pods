import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spaceScopeAllows } from './space-oauth-scope.mjs';

const alice = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const bob = 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb';
const spaceType = 'app.example.bookmarks';
const collection = 'app.example.savedPost';
const permission = { type: 'permission', resource: 'space', spaceType };
const space = { authority: alice, spaceType, skey: 'self' };
const ownRead = { kind: 'read', repositoryDid: alice };
const create = { kind: 'write', action: 'create', repositoryDid: alice, collection };
const delegation = { kind: 'delegate' };
const declaration = { id: spaceType, collections: [collection] };
const can = (overrides = {}) => spaceScopeAllows({
  permission, grantingDid: alice, space, operation: ownRead, declaration, ...overrides
});

test('Space scopes bind the authority, type and key and preserve defaults', () => {
  assert.equal(can(), true);
  assert.equal(can({ space: { ...space, authority: bob } }), false);
  assert.equal(can({ space: { ...space, spaceType: 'app.example.blog' } }), false);
  assert.equal(can({ space: { ...space, skey: 'shared' }, permission: { ...permission, skey: 'self' } }), false);
  assert.equal(can({ space: { ...space, authority: bob }, permission: { ...permission, authority: bob } }), true);
});

test('read_self cannot delegate or read a second owner and read ignores collections', () => {
  assert.equal(can({ permission: { ...permission, action: ['read_self'] } }), true);
  assert.equal(can({ permission: { ...permission, action: ['read_self'] }, operation: delegation }), false);
  assert.equal(can({ permission: { ...permission, action: ['read'] }, operation: delegation }), true);
  assert.equal(can({ operation: { ...ownRead, repositoryDid: bob } }), false);
  assert.equal(can({ permission: { ...permission, collection: ['app.example.other'] } }), true);
});

test('Space writes require own repo, action and current declared or explicit collection', () => {
  assert.equal(can({ operation: create }), true);
  assert.equal(can({ operation: create, declaration: undefined }), false);
  assert.equal(can({ operation: create, permission: { ...permission, spaceType: '*' } }), false);
  assert.equal(can({ operation: create, permission: { ...permission, spaceType: '*', collection: ['*'] } }), true);
  assert.equal(can({ operation: { ...create, repositoryDid: bob } }), false);
  assert.equal(can({ operation: { ...create, collection: 'app.example.savedpost' } }), false);
  assert.equal(can({ operation: create, permission: { ...permission, action: ['read'] } }), false);
});

test('management permissions are separate and unsupported fields fail closed', () => {
  const update = { kind: 'manage', action: 'update' };
  assert.equal(can({ operation: update }), false);
  assert.equal(can({ operation: update, permission: { ...permission, action: ['read_self'], manage: ['update'] } }), true);
  assert.equal(can({ operation: update, permission: { ...permission, manage: ['delete'] } }), false);
  assert.equal(can({ permission: { ...permission, futureRestriction: true } }), false);
  assert.equal(can({ permission: { ...permission, action: ['read', 'read'] } }), false);
  assert.equal(can({ permission: { ...permission, resource: 'repo' } }), false);
});
