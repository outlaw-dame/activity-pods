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

describe('contacts.message: polls are stored with notes', () => {
  function makeService({ markerDone = false, accounts = [], failFor = [] } = {}) {
    const calls = [];
    const service = {
      broker: {
        waitForServices: async () => undefined,
        async call(action, params) {
          calls.push({ action, params });
          if (action === 'triplestore.query') return markerDone;
          if (action === 'auth.account.find') return accounts;
          if (action === 'type-registrations.register' && failFor.includes(params.webId)) throw new Error('boom');
          return undefined;
        }
      },
      actions: { getContainerUri: async ({ webId }) => `${webId}/data/as/note` },
      logger: { info: jest.fn(), warn: jest.fn() }
    };
    service.backfillTypeRegistrations = ContactsMessageService.methods.backfillTypeRegistrations.bind(service);
    return { service, calls, called: action => calls.filter(c => c.action === action).map(c => c.params) };
  }

  test('the container accepts as:Question and keeps the path SemApps derived for as:Note', () => {
    expect(ContactsMessageService.settings.acceptedTypes).toEqual(['as:Note', 'as:Question']);
    expect(ContactsMessageService.settings.path).toBe('/as/note');
  });

  test('existing Pods get the new type on their registration once, then a marker skips it', async () => {
    const { service, called } = makeService({ accounts: [{ webId: ALICE }, {}, { webId: BOB }] });
    await service.backfillTypeRegistrations();

    expect(called('type-registrations.register')).toEqual([
      { types: ['as:Note', 'as:Question'], containerUri: `${ALICE}/data/as/note`, webId: ALICE },
      { types: ['as:Note', 'as:Question'], containerUri: `${BOB}/data/as/note`, webId: BOB }
    ]);
    expect(called('triplestore.update')).toHaveLength(1);
    expect(called('triplestore.update')[0].query).toContain('message-container-types-v1');
  });

  test('a finished backfill reads the marker and does nothing else', async () => {
    const { service, calls } = makeService({ markerDone: true, accounts: [{ webId: ALICE }] });
    await service.backfillTypeRegistrations();
    expect(calls.map(c => c.action)).toEqual(['triplestore.query']);
  });

  test('a Pod that fails keeps the marker unset, so the next start retries', async () => {
    const { service, called } = makeService({ accounts: [{ webId: ALICE }, { webId: BOB }], failFor: [ALICE] });
    await service.backfillTypeRegistrations();
    expect(called('type-registrations.register')).toHaveLength(2);
    expect(called('triplestore.update')).toHaveLength(0);
    expect(service.logger.warn).toHaveBeenCalled();
  });
});
