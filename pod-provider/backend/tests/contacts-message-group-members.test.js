'use strict';

jest.mock('../config/config.js', () => ({ SHAPE_REPOSITORY_URL: 'https://shapes.example/' }));
jest.mock('@semapps/activitypub', () => ({
  ...jest.requireActual('@semapps/activitypub/dist/constants.js'),
  ActivitiesHandlerMixin: {}
}));
jest.mock('@semapps/ldp', () => ({
  arrayOf: value => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]),
  ControlledContainerMixin: {}
}));

const { ContactsMessageService, contactCandidates } = require('../services/contacts/message.mts');

const ALICE = 'https://pod.example/alice';
const BOB = 'https://pod.example/bob';
const CAROL = 'https://remote.example/users/carol';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';

function makeCtx(members = []) {
  const calls = [];
  return {
    calls,
    called: action => calls.filter(call => call.action === action).map(call => call.params),
    async call(action, params) {
      calls.push({ action, params });
      if (action === 'webacl.group.isMember') return members.includes(params.memberId);
      return undefined;
    }
  };
}

const onEmit = (ctx, to) =>
  ContactsMessageService.activities.createNote.onEmit(ctx, { to, object: { id: `${ALICE}/data/as/note/n1` } }, ALICE);

describe("contacts.message: the recipients a Note adds to its author's contacts group", () => {
  test('only actors: not the public address, nor the author or their own collections', () => {
    expect(
      contactCandidates(
        { to: [PUBLIC, 'as:Public', 'Public', `${ALICE}/followers`, `${ALICE}/following`, ALICE, BOB, BOB, CAROL, 42], object: {} },
        ALICE
      )
    ).toEqual([BOB, CAROL]);
  });

  test('a public post and a followers-only post write nothing (upstream: one write per address)', async () => {
    for (const to of [[PUBLIC], [`${ALICE}/followers`]]) {
      const ctx = makeCtx();
      await onEmit(ctx, to);
      expect(ctx.calls).toEqual([]);
    }
  });

  test('a direct message adds a new contact, and only asks about one who is a member already', async () => {
    const ctx = makeCtx([BOB]);
    await onEmit(ctx, [BOB, CAROL]);
    expect(ctx.called('webacl.group.isMember')).toEqual([
      { groupSlug: '/alice/contacts', memberId: BOB, webId: 'system' },
      { groupSlug: '/alice/contacts', memberId: CAROL, webId: 'system' }
    ]);
    expect(ctx.called('webacl.group.addMember')).toEqual([
      { groupSlug: '/alice/contacts', memberUri: CAROL, webId: ALICE }
    ]);
  });
});
