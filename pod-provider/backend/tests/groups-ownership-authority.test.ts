'use strict';

// Legacy group accounts (services/groups.mts): groups.claim must only attach a live group account of this
// provider that the claiming account owns, and groups.create must honour ENABLE_GROUPS and take only safe slugs.
// The actions run against a stand-in ctx.call, so no account, storage or WebID is touched.
jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example', ENABLE_GROUPS: true }));
const providerConfig = require('../config/config.js');
const { GroupsService } = require('../services/groups.mts');
const { isClaimableGroup, isGroupWebIdSyntax, isSafeGroupSlug } = require('../services/utils/group-ownership.mts');

const ALICE = 'https://pods.example/alice';
const BOB = 'https://pods.example/bob';
const GROUP = 'https://pods.example/photography';
const OTHER = 'https://pods.example/other';

/** A call groups.claim made, with its Moleculer call parameters. */
interface RecordedCall {
  action: string;
  params: any;
}

/** The action context of groups.claim. */
interface ClaimCtx {
  params: { username: string; groupWebId: string };
  meta: { webId: string };
  call: jest.Mock<Promise<unknown>, [action: string, params?: unknown]>;
}

function user(overrides: Record<string, unknown> = {}) {
  return { '@id': 'https://pods.example/.account/alice', username: 'alice', webId: ALICE, owns: [], ...overrides };
}
function group(overrides: Record<string, unknown> = {}) {
  return { webId: GROUP, group: true, owner: ALICE, ...overrides };
}
function claimContext({
  principal = ALICE,
  ownerAccount = user(),
  groupAccount = group(),
  groupUri = GROUP
}: {
  principal?: string;
  ownerAccount?: Record<string, unknown> | null;
  groupAccount?: Record<string, unknown> | null;
  groupUri?: string;
} = {}) {
  const calls: RecordedCall[] = [];
  const ctx: ClaimCtx = {
    params: { username: 'alice', groupWebId: groupUri },
    meta: { webId: principal },
    call: jest.fn(async (action: string, params?: unknown) => {
      calls.push({ action, params });
      if (action === 'auth.account.findByUsername') return ownerAccount;
      if (action === 'auth.account.findByWebId') return groupAccount;
      if (action === 'auth.account.update') return true;
      throw new Error('Unexpected service action: ' + action);
    })
  };
  return { ctx, calls };
}
function createContext({
  id = 'photography',
  type = 'foaf:Group',
  ...rest
}: { id?: string; type?: string; webId?: string | null } = {}) {
  // An explicit `webId: undefined` must stay undefined, so no default value here.
  const webId = 'webId' in rest ? rest.webId : ALICE;
  return { params: { id, type }, meta: { webId }, call: jest.fn() };
}

describe('legacy group ownership guards', () => {
  test.each([
    '',
    'not-a-url',
    'javascript:alert(1)',
    'https://user:password@pods.example/group',
    'https://pods.example/group#fragment',
    'https://pods.example/group?secret=1',
    'https://pods.example/group\\malformed',
    'https://pods.example/gro up',
    'https://pods.example/group\n',
    'x'.repeat(2049),
    'https://pods.example/'
  ])('rejects malformed or ambiguous group WebID %j', uri => {
    expect(isGroupWebIdSyntax(uri)).toBe(false);
  });

  test('accepts syntactically valid group WebIDs', () => {
    expect(isGroupWebIdSyntax(GROUP)).toBe(true);
    expect(isGroupWebIdSyntax('http://localhost:3000/team')).toBe(true);
  });

  test.each([
    ['empty group URI', { groupWebId: '', groupAccount: group() }],
    ['whitespace URI', { groupWebId: ' ' + GROUP, groupAccount: group() }],
    ['arbitrary remote URI', { groupWebId: 'https://remote.example/x', groupAccount: null }],
    ['unknown local group', { groupWebId: GROUP, groupAccount: null }],
    ['regular user account', { groupWebId: GROUP, groupAccount: group({ group: false }) }],
    ['string-typed false group flag', { groupWebId: GROUP, groupAccount: group({ group: 'false' }) }],
    ['string-typed disabled group', { groupWebId: GROUP, groupAccount: group({ disabled: 'true' }) }],
    ['typed-value disabled group', { groupWebId: GROUP, groupAccount: group({ disabled: { '@value': true } }) }],
    ['registered ID mismatch', { groupWebId: OTHER, groupAccount: group() }],
    ['disabled group', { groupWebId: GROUP, groupAccount: group({ disabled: true }) }],
    ['deleted group', { groupWebId: GROUP, groupAccount: group({ deletedAt: '2026-11-01T00:00:00.000Z' }) }],
    ['foreign group owner', { groupWebId: GROUP, groupAccount: group({ owner: BOB }) }],
    ['missing group owner', { groupWebId: GROUP, groupAccount: group({ owner: undefined }) }],
    ['array owner', { groupWebId: GROUP, groupAccount: group({ owner: [ALICE] }) }]
  ])('rejects %s', (_name, args) => {
    expect(isClaimableGroup({ ownerWebId: ALICE, ...args })).toBe(false);
  });

  test.each([
    ['a string flag, as migrations write it', 'true'],
    ['a JSON-LD typed value', { '@value': true }],
    ['a JSON-LD typed string value', { '@value': 'true' }]
  ])('accepts a group flag stored as %s', (_name, flag) => {
    expect(isClaimableGroup({ groupWebId: GROUP, groupAccount: group({ group: flag }), ownerWebId: ALICE })).toBe(true);
  });

  test('accepts an exact provider group and its exact owner only', () => {
    expect(isClaimableGroup({ groupWebId: GROUP, groupAccount: group(), ownerWebId: ALICE })).toBe(true);
    expect(isClaimableGroup({ groupWebId: GROUP, groupAccount: group(), ownerWebId: BOB })).toBe(false);
  });

  test('a system call skips the owner binding but still needs an existing group', () => {
    expect(
      isClaimableGroup({ groupWebId: GROUP, groupAccount: group({ owner: BOB }), trustedProviderCall: true })
    ).toBe(true);
    expect(
      isClaimableGroup({ groupWebId: GROUP, groupAccount: group({ group: false }), trustedProviderCall: true })
    ).toBe(false);
    expect(isClaimableGroup({ groupWebId: OTHER, groupAccount: group(), trustedProviderCall: true })).toBe(false);
  });

  test.each([
    '../admin',
    '/settings',
    'a/b',
    'a%2Fb',
    'http://evil.example',
    'a?b',
    'a#b',
    'a b',
    '__proto__',
    '',
    'a'.repeat(65),
    'ä',
    'A9',
    undefined
  ])('rejects unsafe group slug %j', slug => {
    expect(isSafeGroupSlug(slug)).toBe(false);
  });

  test.each(['a', 'photography', 'photo-club', 'photo_club', 'a9'])('accepts safe group slug %s', slug => {
    expect(isSafeGroupSlug(slug)).toBe(true);
  });
});

describe('groups.claim', () => {
  test('a valid claim by the group owner attaches the exact group URI', async () => {
    const { ctx, calls } = claimContext();
    await GroupsService.actions.claim(ctx);
    expect(calls.filter(x => x.action === 'auth.account.update')).toEqual([
      { action: 'auth.account.update', params: { id: user()['@id'], owns: [GROUP] } }
    ]);
  });

  test('a valid claim keeps the groups already owned', async () => {
    const { ctx, calls } = claimContext({ ownerAccount: user({ owns: OTHER }) });
    await GroupsService.actions.claim(ctx);
    expect(calls.find(x => x.action === 'auth.account.update')!.params.owns).toEqual([OTHER, GROUP]);
  });

  test('a system call may attach an existing group whatever its owner', async () => {
    const { ctx, calls } = claimContext({ principal: 'system', groupAccount: group({ owner: BOB }) });
    await GroupsService.actions.claim(ctx);
    expect(calls.some(x => x.action === 'auth.account.update')).toBe(true);
  });

  test('replaying a claim does not append a duplicate or write again', async () => {
    const { ctx, calls } = claimContext({ ownerAccount: user({ owns: [GROUP] }) });
    await GroupsService.actions.claim(ctx);
    expect(calls.some(x => x.action === 'auth.account.update')).toBe(false);
  });

  test.each([
    ['disabled', { disabled: true }],
    ['deleted', { deletedAt: '2026-11-01T00:00:00.000Z' }]
  ])('rejects a claim by a %s owner account', async (_name, state) => {
    const { ctx, calls } = claimContext({ ownerAccount: user(state) });
    await expect(GroupsService.actions.claim(ctx)).rejects.toThrow();
    expect(calls.some(x => x.action === 'auth.account.findByWebId')).toBe(false);
    expect(calls.some(x => x.action === 'auth.account.update')).toBe(false);
  });

  test('denies claiming a group owned by another user', async () => {
    const { ctx, calls } = claimContext({ groupAccount: group({ owner: BOB }) });
    await expect(GroupsService.actions.claim(ctx)).rejects.toThrow();
    expect(calls.some(x => x.action === 'auth.account.update')).toBe(false);
  });

  test.each([
    ['a local Person account', group({ group: false })],
    ['an unregistered URI', null],
    ['a deleted group', group({ deletedAt: '2026-11-01T00:00:00.000Z' })]
  ])('denies claiming %s', async (_name, groupAccount) => {
    const { ctx, calls } = claimContext({ groupAccount });
    await expect(GroupsService.actions.claim(ctx)).rejects.toThrow();
    expect(calls.some(x => x.action === 'auth.account.update')).toBe(false);
  });

  test('rejects a malformed group WebID before the group lookup', async () => {
    const { ctx, calls } = claimContext({ groupUri: 'javascript:alert(1)' });
    await expect(GroupsService.actions.claim(ctx)).rejects.toThrow();
    expect(calls.map(x => x.action)).toEqual(['auth.account.findByUsername']);
  });

  test('rejects a caller acting for another account before the group lookup', async () => {
    const { ctx, calls } = claimContext({ principal: BOB });
    await expect(GroupsService.actions.claim(ctx)).rejects.toThrow();
    expect(calls.map(x => x.action)).toEqual(['auth.account.findByUsername']);
  });

  test('a failed group lookup does not become a write', async () => {
    const { ctx } = claimContext();
    ctx.call = jest.fn(async action => {
      if (action === 'auth.account.findByUsername') return user();
      throw new Error('Storage temporarily unavailable');
    });
    await expect(GroupsService.actions.claim(ctx)).rejects.toThrow('Storage temporarily unavailable');
    expect(ctx.call.mock.calls.some(([action]) => action === 'auth.account.update')).toBe(false);
  });
});

describe('groups.create preflight', () => {
  test('is refused when the provider has groups disabled, before any call', async () => {
    const previous = providerConfig.ENABLE_GROUPS;
    providerConfig.ENABLE_GROUPS = false;
    try {
      const ctx = createContext();
      await expect(GroupsService.actions.create(ctx)).rejects.toThrow();
      expect(ctx.call).not.toHaveBeenCalled();
    } finally {
      providerConfig.ENABLE_GROUPS = previous;
    }
  });

  test.each(['../admin', '/profile', 'other/path', 'bad%2Fslug', 'a?b', 'a#b', 'Photo', '', 'x'.repeat(65)])(
    'rejects the slug %j before any call',
    async id => {
      const ctx = createContext({ id });
      await expect(GroupsService.actions.create(ctx)).rejects.toThrow();
      expect(ctx.call).not.toHaveBeenCalled();
    }
  );

  test.each([undefined, null, 'system'])('rejects creation for webId %j before any call', async webId => {
    const ctx = createContext({ webId });
    await expect(GroupsService.actions.create(ctx)).rejects.toThrow();
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('a valid request reaches the owner check', async () => {
    const ctx = createContext();
    ctx.call.mockResolvedValueOnce(null);
    await expect(GroupsService.actions.create(ctx)).rejects.toThrow();
    expect(ctx.call.mock.calls.map(([action]) => action)).toEqual(['activitypub.actor.get']);
  });
});
