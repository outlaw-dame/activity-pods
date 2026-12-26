'use strict';

jest.mock('../config/config.js', () => ({ SHAPE_REPOSITORY_URL: 'https://shapes.example/' }));
jest.mock('@semapps/activitypub', () => ({
  ...jest.requireActual('@semapps/activitypub/dist/constants.js'),
  ActivitiesHandlerMixin: {}
}));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]),
  ControlledContainerMixin: {}
}));

const { ContactsMessageService, contactCandidates, isDirectMessageTo } = require('../services/contacts/message.mts');

const ALICE = 'https://pod.example/alice';
const BOB = 'https://pod.example/bob';
const CAROL = 'https://remote.example/users/carol';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';

// A recorded Moleculer call; params are whatever the service sent.
interface RecordedCall {
  action: string;
  params: any;
}

function makeCtx(members: string[] = []) {
  const calls: RecordedCall[] = [];
  return {
    calls,
    called: (action: string) => calls.filter(call => call.action === action).map(call => call.params),
    async call(action: string, params: any) {
      calls.push({ action, params });
      if (action === 'webacl.group.isMember') return members.includes(params.memberId);
      return undefined;
    }
  };
}

const onEmit = (ctx: ReturnType<typeof makeCtx>, to: unknown[]) =>
  ContactsMessageService.activities.createNote.onEmit(ctx, { to, object: { id: `${ALICE}/data/as/note/n1` } }, ALICE);

describe("contacts.message: the recipients a Note adds to its author's contacts group", () => {
  test('only actors: not the public address, nor the author or their own collections', () => {
    expect(
      contactCandidates(
        {
          to: [PUBLIC, 'as:Public', 'Public', `${ALICE}/followers`, `${ALICE}/following`, ALICE, BOB, BOB, CAROL, 42],
          object: {}
        },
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
  interface MakeServiceOptions {
    markerDone?: boolean;
    accounts?: { webId?: string }[];
    failFor?: string[];
  }
  interface FakeService {
    broker: { waitForServices: () => Promise<undefined>; call(action: string, params: any): Promise<unknown> };
    actions: { getContainerUri: (params: { webId: string }) => Promise<string> };
    logger: { info: jest.Mock; warn: jest.Mock };
    backfillTypeRegistrations?: () => Promise<void>;
  }
  function makeService({ markerDone = false, accounts = [], failFor = [] }: MakeServiceOptions = {}) {
    const calls: RecordedCall[] = [];
    const service: FakeService = {
      broker: {
        waitForServices: async () => undefined,
        async call(action: string, params: any) {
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
    return { service, calls, called: (action: string) => calls.filter(c => c.action === action).map(c => c.params) };
  }

  test('the container accepts as:Question and keeps the path SemApps derived for as:Note', () => {
    expect(ContactsMessageService.settings.acceptedTypes).toEqual(['as:Note', 'as:Question']);
    expect(ContactsMessageService.settings.path).toBe('/as/note');
  });

  test('existing Pods get the new type on their registration once, then a marker skips it', async () => {
    const { service, called } = makeService({ accounts: [{ webId: ALICE }, {}, { webId: BOB }] });
    await service.backfillTypeRegistrations!();

    expect(called('type-registrations.register')).toEqual([
      { types: ['as:Note', 'as:Question'], containerUri: `${ALICE}/data/as/note`, webId: ALICE },
      { types: ['as:Note', 'as:Question'], containerUri: `${BOB}/data/as/note`, webId: BOB }
    ]);
    expect(called('triplestore.update')).toHaveLength(1);
    expect(called('triplestore.update')[0].query).toContain('message-container-types-v1');
  });

  test('a finished backfill reads the marker and does nothing else', async () => {
    const { service, calls } = makeService({ markerDone: true, accounts: [{ webId: ALICE }] });
    await service.backfillTypeRegistrations!();
    expect(calls.map(c => c.action)).toEqual(['triplestore.query']);
  });

  test('a Pod that fails keeps the marker unset, so the next start retries', async () => {
    const { service, called } = makeService({ accounts: [{ webId: ALICE }, { webId: BOB }], failFor: [ALICE] });
    await service.backfillTypeRegistrations!();
    expect(called('type-registrations.register')).toHaveLength(2);
    expect(called('triplestore.update')).toHaveLength(0);
    expect(service.logger.warn).toHaveBeenCalled();
  });
});

describe('which received notes are emailed as messages', () => {
  test('a note addressed only to the recipient is a direct message', () => {
    expect(isDirectMessageTo({ to: [BOB], object: {} }, BOB)).toBe(true);
  });
  test('a public note that mentions the recipient in `to` is not', () => {
    expect(isDirectMessageTo({ to: [PUBLIC, BOB], cc: [`${ALICE}/followers`], object: {} }, BOB)).toBe(false);
  });
  test('an unlisted note (public address in `cc`) is not', () => {
    expect(isDirectMessageTo({ to: [BOB], cc: ['as:Public'], object: {} }, BOB)).toBe(false);
  });
  test('a note where the recipient is only in `cc` is not', () => {
    expect(isDirectMessageTo({ to: [CAROL], cc: [BOB], object: {} }, BOB)).toBe(false);
  });
  test('the onReceive handler sends no mail for a public mention', async () => {
    const ctx = makeCtx();
    const activity = { to: [PUBLIC, BOB], cc: [`${ALICE}/followers`], object: { id: 'https://pod.example/alice/n/1' } };
    await ContactsMessageService.activities.createNote.onReceive(ctx, activity, BOB);
    expect(ctx.called('mail-notifications.notify')).toHaveLength(0);
  });
  test('the onReceive handler mails a direct message', async () => {
    const ctx = makeCtx();
    await ContactsMessageService.activities.createNote.onReceive(
      ctx,
      { to: [BOB], object: { id: 'https://pod.example/alice/n/2' } },
      BOB
    );
    expect(ctx.called('mail-notifications.notify')).toHaveLength(1);
  });
});
