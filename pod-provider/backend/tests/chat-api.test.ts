jest.mock('../config/config', () => ({ BASE_URL: 'http://localhost:3000', PORT: 3000 }));

const { ChatApiService, chatActivityKind } = require('../services/chat-api.service.mts');
const {
  checkVaultItem,
  checkConversationMembers,
  decodeVaultCursor,
  encodeVaultCursor,
  vaultSlug,
  MAX_CIPHERTEXT_CHARS,
  CHAT_SEQUENCE_PREDICATE
} = require('../lib/chat-vault.mts');
const { KNOWN_CONSENT_SCOPES, validateAppConsent } = require('../lib/user-settings-validators.mts');

const BASE = 'http://localhost:3000';
const ALICE = `${BASE}/alice`;
const BOB = 'https://remote.example/users/bob';
const STORAGE = `${BASE}/alice/data`;
const VAULT = `${STORAGE}/chat-vault/`;
const CONVERSATION = `${STORAGE}/as/collection/c1`;

// A Moleculer call: the action name, its params and the call options.
type CallArgs = [action: string, params?: any, opts?: any];
type Answer = (action: string, params: any, opts: any) => unknown;
interface FakeService {
  // The service's own settings with the test's overrides on top.
  settings: any;
  logger: { info: jest.Mock; warn: jest.Mock };
  broker: { call: jest.Mock };
  locks: Map<unknown, unknown>;
  sequences: Map<unknown, unknown>;
  [method: string]: unknown;
}
type FetchMock = jest.Mock<Promise<Response>, [url: string, init: { headers: Record<string, string>; body: string }]>;

function createService() {
  const service: FakeService = {
    settings: { ...ChatApiService.settings, baseUrl: BASE, enabled: true },
    logger: { info: jest.fn(), warn: jest.fn() },
    broker: { call: jest.fn() },
    locks: new Map(),
    sequences: new Map()
  };
  for (const [name, method] of Object.entries(
    ChatApiService.methods as Record<string, (...args: unknown[]) => unknown>
  ))
    service[name] = method.bind(service);
  return service;
}

function run(service: FakeService, action: string, ctx: unknown) {
  return ChatApiService.actions[action].handler.call(service, ctx);
}

function createCtx(params: Record<string, unknown>, answer: Answer, meta = { webId: ALICE }) {
  return {
    meta: { ...meta },
    params,
    call: jest.fn<Promise<unknown>, CallArgs>(async (action, callParams, opts) => {
      if (action === 'user-settings-api.delegatedAccess') return { ownerWebId: ALICE, clientId: null };
      if (action === 'solid-storage.getUrl') return STORAGE;
      if (action === 'chat.vault-objects.getContainerUri') return VAULT;
      return answer(action, callParams, opts);
    })
  };
}

const b64 = (n: number) => Buffer.alloc(n, 7).toString('base64');

describe('Chat consent scopes', () => {
  it('knows read:chat and write:chat, and write needs read', () => {
    expect(KNOWN_CONSENT_SCOPES.has('read:chat')).toBe(true);
    expect(KNOWN_CONSENT_SCOPES.has('write:chat')).toBe(true);
    expect(validateAppConsent({ clientId: 'https://app.example', permissions: ['write:chat'] })).toMatch(
      /requires read:chat/
    );
    expect(
      validateAppConsent({ clientId: 'https://app.example', permissions: ['read:chat', 'write:chat'] })
    ).toBeNull();
  });
});

describe('vault item rules', () => {
  const good = { itemKey: 'history:conv-1:2026-12-23', kind: 'history', ciphertext: b64(30), keyId: 'hk-1' };

  it('takes a well-formed item and reads ifVersion', () => {
    expect(checkVaultItem(good)).toEqual({ ok: true, value: { ...good, ifVersion: null } });
    expect(checkVaultItem({ ...good, ifVersion: 0 }).ok).toBe(true);
  });

  it.each([
    ['an unknown kind', { kind: 'secrets' }],
    ['a key with a slash', { itemKey: 'a/b' }],
    ['unpadded base64', { ciphertext: 'abc' }],
    ['text that is not base64', { ciphertext: 'ab$=' }],
    ['ciphertext over the limit', { ciphertext: 'A'.repeat(MAX_CIPHERTEXT_CHARS + 4) }],
    ['a negative version', { ifVersion: -1 }],
    ['a fractional version', { ifVersion: 1.5 }],
    ['a key id with spaces', { keyId: 'a b' }]
  ])('refuses %s', (_label, change) => {
    expect(checkVaultItem({ ...good, ...change }).ok).toBe(false);
  });

  it('names an item by a hash of its owner and key, never the key itself', () => {
    const slug = vaultSlug(ALICE, 'filters');
    expect(slug).toMatch(/^[0-9a-f]{40}$/);
    expect(vaultSlug(ALICE, 'filters')).toBe(slug);
    expect(vaultSlug(BOB, 'filters')).not.toBe(slug);
  });

  it('round-trips a cursor and refuses a forged one', () => {
    const cursor = { modified: '2026-12-23T18:00:00.000Z', uri: `${VAULT}abc` };
    expect(decodeVaultCursor(encodeVaultCursor(cursor))).toEqual(cursor);
    const forged = Buffer.from(JSON.stringify({ m: '2026-12-23T18:00:00Z" } DROP', u: `${VAULT}a` })).toString(
      'base64url'
    );
    expect(decodeVaultCursor(forged)).toBeNull();
    const badUri = Buffer.from(JSON.stringify({ m: '2026-12-23T18:00:00Z', u: 'x> } INSERT' })).toString('base64url');
    expect(decodeVaultCursor(badUri)).toBeNull();
  });
});

describe('conversation members', () => {
  it('adds the owner and drops repeats', () => {
    expect(checkConversationMembers([BOB, BOB], ALICE)).toEqual({ ok: true, value: [ALICE, BOB] });
  });
  it('needs another member and refuses what is not an http(s) URI', () => {
    expect(checkConversationMembers([ALICE], ALICE).ok).toBe(false);
    expect(checkConversationMembers(['did:plc:x'], ALICE).ok).toBe(false);
    expect(checkConversationMembers(['https://a.example/u> . }'], ALICE).ok).toBe(false);
  });
});

describe('chat-api access', () => {
  it('asks for read:chat or write:chat when reading, and write:chat when writing', async () => {
    const service = createService();
    const ctx = createCtx({}, async () => ({ items: [], next: null }));
    await run(service, 'messages', ctx);
    expect(ctx.call).toHaveBeenCalledWith('user-settings-api.delegatedAccess', {
      permissions: ['read:chat', 'write:chat']
    });
    const vaultCtx = createCtx({ itemKey: 'filters' }, async action =>
      action === 'ldp.container.exist' ? false : null
    );
    await run(service, 'vaultDelete', vaultCtx);
    expect(vaultCtx.call).toHaveBeenCalledWith('user-settings-api.delegatedAccess', { permissions: ['write:chat'] });
  });

  it('refuses an anonymous caller and an account of another provider', async () => {
    const service = createService();
    await expect(
      run(
        service,
        'messages',
        createCtx({}, async () => null, { webId: 'anon' })
      )
    ).rejects.toMatchObject({
      code: 401
    });
    const elsewhere = createCtx({}, async () => null);
    elsewhere.call = jest.fn<Promise<unknown>, CallArgs>(async action =>
      action === 'user-settings-api.delegatedAccess' ? { ownerWebId: 'https://evil.example/alice' } : null
    );
    await expect(run(service, 'messages', elsewhere)).rejects.toMatchObject({ code: 403 });
  });
});

describe('chat-api send', () => {
  const message = {
    type: 'Create',
    to: [BOB],
    object: { type: 'PrivateMessage', mediaType: 'message/mls', encoding: 'base64', content: b64(12) }
  };

  it('posts an MLS message to the owner’s outbox as the owner', async () => {
    const service = createService();
    const ctx = createCtx({ activity: { ...message, id: 'https://evil.example/forged' } }, async (action, params) => {
      if (action === 'activitypub.actor.get') return { outbox: `${ALICE}/outbox` };
      if (action === 'activitypub.outbox.post') return { id: `${ALICE}/activities/1`, ...params };
      return null;
    });
    await expect(run(service, 'send', ctx)).resolves.toEqual({ id: `${ALICE}/activities/1` });
    const post = ctx.call.mock.calls.find(([action]) => action === 'activitypub.outbox.post')!;
    expect(post[1].collectionUri).toBe(`${ALICE}/outbox`);
    expect(post[1].actor).toBe(ALICE);
    expect(post[1].id).toBeUndefined();
    expect(post[2].meta.webId).toBe(ALICE);
    expect(post[2].meta.impersonatedUser).toBeUndefined();
  });

  it('refuses anything that is not MLS, and an activity of another actor', async () => {
    const service = createService();
    const note = { type: 'Create', to: [BOB], object: { type: 'Note', content: 'hi' } };
    await expect(
      run(
        service,
        'send',
        createCtx({ activity: note }, async () => null)
      )
    ).rejects.toMatchObject({
      code: 400
    });
    await expect(
      run(
        service,
        'send',
        createCtx({ activity: { ...message, actor: BOB } }, async () => null)
      )
    ).rejects.toMatchObject({ code: 400 });
    expect(chatActivityKind({ type: 'Follow', object: BOB })).toBeNull();
    expect(chatActivityKind({ type: 'Add', object: { type: 'KeyPackage' } })).toBe('keyPackage');
  });

  it('deletes only the owner’s own KeyPackage', async () => {
    const service = createService();
    const outside = createCtx(
      { activity: { type: 'Delete', object: `${BASE}/bob/data/mls-key-packages/1` } },
      async () => null
    );
    await expect(run(service, 'send', outside)).rejects.toMatchObject({ code: 400 });
    const notKeyPackage = createCtx({ activity: { type: 'Delete', object: `${STORAGE}/notes/1` } }, async action =>
      action === 'ldp.resource.get' ? { type: 'Note' } : null
    );
    await expect(run(service, 'send', notKeyPackage)).rejects.toMatchObject({ code: 400 });
  });
});

describe('chat-api vault', () => {
  const item = { itemKey: 'filters', kind: 'filters', ciphertext: b64(24), keyId: 'fk-1' };

  it('creates an item at version 1 with a hashed name, making the container when missing', async () => {
    const service = createService();
    const ctx = createCtx({ item: { ...item, ifVersion: 0 } }, async action => {
      if (action === 'ldp.container.exist') return false;
      if (action === 'ldp.resource.get') throw Object.assign(new Error('gone'), { code: 404 });
      if (action === 'triplestore.query') return [{ count: { value: '3' } }];
      return null;
    });
    const result = await run(service, 'vaultPut', ctx);
    expect(result).toMatchObject({ itemKey: 'filters', kind: 'filters', version: 1 });
    expect(ctx.call).toHaveBeenCalledWith(
      'ldp.container.createAndAttach',
      { containerUri: VAULT, webId: ALICE },
      expect.anything()
    );
    const post = ctx.call.mock.calls.find(([action]) => action === 'ldp.container.post')!;
    expect(post[1].forcedResourceUri).toBe(`${VAULT}${vaultSlug(ALICE, 'filters')}`);
    expect(post[1].resource).toMatchObject({ vaultKind: 'filters', version: 1, ciphertext: item.ciphertext });
    expect(post[1].webId).toBe('system');
  });

  it('replaces an item when the version matches, and refuses a stale one with the current version', async () => {
    const service = createService();
    const stored = { type: 'apods:ChatVaultItem', itemKey: 'filters', vaultKind: 'filters', keyId: 'fk-1', version: 4 };
    const answer: Answer = async action => {
      if (action === 'ldp.container.exist') return true;
      if (action === 'ldp.resource.get') return stored;
      return null;
    };
    const ok = createCtx({ item: { ...item, ifVersion: 4 } }, answer);
    await expect(run(service, 'vaultPut', ok)).resolves.toMatchObject({ version: 5 });
    expect(ok.call.mock.calls.some(([action]) => action === 'ldp.resource.put')).toBe(true);
    const stale = createCtx({ item: { ...item, ifVersion: 3 } }, answer);
    await expect(run(service, 'vaultPut', stale)).rejects.toMatchObject({
      code: 409,
      type: 'VAULT_VERSION_CONFLICT',
      data: { version: 4 }
    });
  });

  it('refuses a new item once the vault is full', async () => {
    const service = createService();
    const ctx = createCtx({ item }, async action => {
      if (action === 'ldp.container.exist') return true;
      if (action === 'ldp.resource.get') throw Object.assign(new Error('gone'), { code: 404 });
      if (action === 'triplestore.query') return [{ count: { value: '20000' } }];
      return null;
    });
    await expect(run(service, 'vaultPut', ctx)).rejects.toMatchObject({ code: 413 });
  });

  it('lists without ciphertext by default, and returns nothing before the vault exists', async () => {
    const service = createService();
    const empty = createCtx({}, async action => (action === 'ldp.container.exist' ? false : null));
    await expect(run(service, 'vaultList', empty)).resolves.toEqual({ items: [], next: null });
    let query = '';
    const ctx = createCtx({ kind: 'history', limit: '1' }, async (action, params) => {
      if (action === 'ldp.container.exist') return true;
      if (action === 'triplestore.query') {
        query = params.query;
        return [
          {
            item: { value: `${VAULT}a` },
            itemKey: { value: 'h1' },
            kind: { value: 'history' },
            keyId: { value: 'k' },
            version: { value: '2' },
            modified: { value: '2026-12-23T18:00:00.000Z' }
          },
          {
            item: { value: `${VAULT}b` },
            itemKey: { value: 'h2' },
            kind: { value: 'history' },
            keyId: { value: 'k' },
            version: { value: '1' },
            modified: { value: '2026-12-22T18:00:00.000Z' }
          }
        ];
      }
      return null;
    });
    const page = await run(service, 'vaultList', ctx);
    expect(query).not.toContain('ciphertext');
    expect(query).toContain('FILTER(?kind = "history")');
    expect(page.items).toEqual([
      { itemKey: 'h1', kind: 'history', keyId: 'k', version: 2, modified: '2026-12-23T18:00:00.000Z' }
    ]);
    expect(decodeVaultCursor(page.next)).toEqual({ modified: '2026-12-23T18:00:00.000Z', uri: `${VAULT}a` });
    await expect(
      run(
        service,
        'vaultList',
        createCtx({ kind: 'secrets' }, async () => null)
      )
    ).rejects.toMatchObject({
      code: 400
    });
  });
});

describe('conversation order', () => {
  const activity = {
    id: 'https://remote.example/activities/9',
    type: 'Create',
    actor: BOB,
    object: { type: 'PrivateMessage', conversation: CONVERSATION }
  };

  function orderCtx({ member = true, already = false, last = '2' } = {}) {
    return createCtx({ ownerUri: ALICE, activity }, async (action, params) => {
      if (action === 'triplestore.query') {
        const q = params.query;
        if (q.includes('ChatConversation')) return true;
        if (q.includes('chatMember')) return member;
        if (q.startsWith('ASK') && q.includes('items')) return already;
        if (q.includes('MAX(')) return [{ last: { value: last } }];
      }
      return null;
    });
  }

  it('gives a member’s message the next number, once', async () => {
    const service = createService();
    const ctx = orderCtx();
    await expect(run(service, 'noteConversationMessage', ctx)).resolves.toEqual({ added: true, sequence: 3 });
    const update = ctx.call.mock.calls.find(([action]) => action === 'triplestore.update')!;
    expect(update[1].query).toContain(`<${activity.id}> <${CHAT_SEQUENCE_PREDICATE}> "3"`);
    expect(ctx.call).toHaveBeenCalledWith(
      'activitypub.collection.add',
      { collectionUri: CONVERSATION, itemUri: activity.id },
      expect.anything()
    );
    // The next one counts on from the number it kept.
    await expect(run(service, 'noteConversationMessage', orderCtx({ last: '0' }))).resolves.toEqual({
      added: true,
      sequence: 4
    });
    await expect(run(service, 'noteConversationMessage', orderCtx({ already: true }))).resolves.toEqual({
      added: false
    });
  });

  it('leaves alone a message from someone who isn’t a member, or a conversation kept elsewhere', async () => {
    const service = createService();
    await expect(run(service, 'noteConversationMessage', orderCtx({ member: false }))).resolves.toEqual({
      added: false
    });
    const elsewhere = createCtx(
      {
        ownerUri: ALICE,
        activity: { ...activity, object: { ...activity.object, conversation: 'https://remote.example/c/1' } }
      },
      async () => true
    );
    await expect(run(service, 'noteConversationMessage', elsewhere)).resolves.toEqual({ added: false });
  });

  it('numbers messages that arrive together one after another', async () => {
    const service = createService();
    let last = 0;
    const ctx = (id: string) =>
      createCtx({ ownerUri: ALICE, activity: { ...activity, id } }, async (action, params) => {
        if (action === 'triplestore.query') {
          const q = params.query;
          if (q.includes('ChatConversation') || q.includes('chatMember')) return true;
          if (q.startsWith('ASK')) return false;
          if (q.includes('MAX(')) return [{ last: { value: String(last) } }];
        }
        if (action === 'triplestore.update') {
          await new Promise(resolve => setTimeout(resolve, 5));
          last += 1;
        }
        return null;
      });
    const results = await Promise.all(
      ['a', 'b', 'c'].map(id => run(service, 'noteConversationMessage', ctx(`https://remote.example/activities/${id}`)))
    );
    expect(results.map(r => r.sequence)).toEqual([1, 2, 3]);
  });
});

describe('keyword filters shared as Bluesky muted words', () => {
  const {
    mutedWordsFromFilters,
    UserSettingsApiService
  } = require('../services/dashboard/user-settings-api.service.mts');
  const NOW = Date.parse('2026-12-23T12:00:00Z');

  it('takes the sharing setting only as true or false', () => {
    const { validatePreference } = require('../lib/user-settings-validators.mts');
    expect(validatePreference({ category: 'keyword-filter-sharing', value: true })).toBeNull();
    expect(validatePreference({ category: 'keyword-filter-sharing', value: 'yes' })).toMatch(/true or false/);
  });

  it('turns the filters that are on into muted words, one per term', () => {
    const items = mutedWordsFromFilters(
      [
        { id: 'f1', terms: ['Spoiler', ' finale '], contexts: [] },
        { id: 'f2', terms: ['#nsfw'], scope: 'tags', expiresAt: '2027-01-01T00:00:00Z' },
        { id: 'f3', terms: ['off'], enabled: false },
        { id: 'f4', terms: ['ended'], expiresAt: '2026-12-01T00:00:00Z' },
        { id: 'f5', terms: ['dm only'], contexts: ['messages'] },
        { id: 'f6', pattern: 'spoiler' }
      ],
      NOW
    );
    expect(items.map(({ value, targets }: { value: string; targets: string[] }) => ({ value, targets }))).toEqual([
      { value: 'Spoiler', targets: ['content', 'tag'] },
      { value: 'finale', targets: ['content', 'tag'] },
      { value: '#nsfw', targets: ['tag'] }
    ]);
    expect(items[2].expiresAt).toBe('2027-01-01T00:00:00.000Z');
    expect(items[0].id).toMatch(/^apods-[0-9a-f]{24}$/);
    expect(mutedWordsFromFilters([{ id: 'f1', terms: ['Spoiler'] }], NOW)[0].id).toBe(items[0].id);
  });

  it('sends the whole list while sharing is on, none when it is off, and nothing for an account hosted elsewhere', async () => {
    const service = {
      logger: { warn: jest.fn() },
      ...UserSettingsApiService.methods,
      getAtprotoBindingForWebId: jest.fn(async () => ({ atprotoDid: 'did:plc:alice' })),
      isExternalAtprotoBinding: () => false,
      listByContainer: jest.fn(async (_ctx, _webId, container) =>
        container === 'preferences'
          ? [{ id: 'p1', category: 'keyword-filter-sharing', value: sharing }]
          : [{ id: 'f1', terms: ['spoiler'] }]
      )
    };
    let sharing = true;
    const ctx = { meta: { webId: ALICE }, call: jest.fn(async () => ({ changed: true })) };
    await service.pushMutedWordsToPreferences(ctx, ALICE);
    expect(ctx.call).toHaveBeenCalledWith('atproto.block-enforcement.setMutedWords', {
      ownerUri: ALICE,
      items: [expect.objectContaining({ value: 'spoiler', targets: ['content', 'tag'] })]
    });
    // Sharing off: the muted words are taken away, whatever filters are readable.
    sharing = false;
    ctx.call.mockClear();
    await service.pushMutedWordsToPreferences(ctx, ALICE);
    expect(ctx.call).toHaveBeenCalledWith('atproto.block-enforcement.setMutedWords', { ownerUri: ALICE, items: [] });
    service.isExternalAtprotoBinding = () => true;
    ctx.call.mockClear();
    await service.pushMutedWordsToPreferences(ctx, ALICE);
    expect(ctx.call).not.toHaveBeenCalled();
  });
});

describe('Bluesky chat through the sidecar', () => {
  const realFetch = global.fetch;
  afterEach(() => {
    global.fetch = realFetch;
  });

  function bskyService() {
    const service = createService();
    service.settings = {
      ...service.settings,
      sidecarUrl: 'http://sidecar:8080',
      sidecarToken: 'tok',
      bskyTimeoutMs: 1000
    };
    return service;
  }

  it('passes a read on as the owner, with the sidecar token', async () => {
    const service = bskyService();
    global.fetch = jest.fn(async () => new Response(JSON.stringify({ convos: [] }), { status: 200 }));
    const ctx = createCtx({ nsid: 'chat.bsky.convo.listConvos', limit: '20' }, () => null);
    await expect(run(service, 'bskyRead', ctx)).resolves.toEqual({ convos: [] });
    const [url, init] = (global.fetch as unknown as FetchMock).mock.calls[0]!;
    expect(url).toBe('http://sidecar:8080/internal/atproto/chat');
    expect(init.headers.authorization).toBe('Bearer tok');
    expect(JSON.parse(init.body)).toEqual({
      webId: ALICE,
      method: 'GET',
      nsid: 'chat.bsky.convo.listConvos',
      query: { limit: '20' }
    });
    expect(ctx.call).toHaveBeenCalledWith('user-settings-api.delegatedAccess', {
      permissions: ['read:chat', 'write:chat']
    });
  });

  it('needs write:chat to send, and sends the body', async () => {
    const service = bskyService();
    global.fetch = jest.fn(async () => new Response(JSON.stringify({ id: 'm1' }), { status: 200 }));
    const ctx = createCtx({ nsid: 'chat.bsky.convo.sendMessage', convoId: 'c1', message: { text: 'hi' } }, () => null);
    await expect(run(service, 'bskyWrite', ctx)).resolves.toEqual({ id: 'm1' });
    expect(ctx.call).toHaveBeenCalledWith('user-settings-api.delegatedAccess', { permissions: ['write:chat'] });
    expect(JSON.parse((global.fetch as unknown as FetchMock).mock.calls[0]![1].body).body).toEqual({
      convoId: 'c1',
      message: { text: 'hi' }
    });
  });

  it('passes on Bluesky group chat calls with write:chat', async () => {
    const service = bskyService();
    global.fetch = jest.fn(async () => new Response(JSON.stringify({ convo: { id: 'g1' } }), { status: 200 }));
    const ctx = createCtx({ nsid: 'chat.bsky.group.createGroup', name: 'Pottery', members: ['did:plc:b'] }, () => null);
    await expect(run(service, 'bskyWrite', ctx)).resolves.toEqual({ convo: { id: 'g1' } });
    expect(ctx.call).toHaveBeenCalledWith('user-settings-api.delegatedAccess', { permissions: ['write:chat'] });
    expect(JSON.parse((global.fetch as unknown as FetchMock).mock.calls[0]![1].body)).toMatchObject({
      nsid: 'chat.bsky.group.createGroup',
      body: { name: 'Pottery', members: ['did:plc:b'] }
    });
    await expect(
      run(
        service,
        'bskyRead',
        createCtx({ nsid: 'chat.bsky.group.listMutualGroups' }, () => null)
      )
    ).rejects.toMatchObject({ code: 400 });
  });

  it('refuses methods outside the list, and a write method by GET', async () => {
    const service = bskyService();
    global.fetch = jest.fn();
    for (const [action, nsid] of [
      ['bskyRead', 'chat.bsky.moderation.getActorMetadata'],
      ['bskyRead', 'chat.bsky.convo.sendMessage'],
      ['bskyWrite', 'chat.bsky.convo.listConvos'],
      ['bskyRead', 'app.bsky.feed.getTimeline']
    ] as [string, string][]) {
      await expect(
        run(
          service,
          action,
          createCtx({ nsid }, () => null)
        )
      ).rejects.toMatchObject({ code: 400 });
    }
    expect(global.fetch).not.toHaveBeenCalled();
  });

  it('says so when the account has no Bluesky identity, and hides the sidecar token refusal', async () => {
    const service = bskyService();
    global.fetch = jest.fn(async () => new Response(JSON.stringify({ error: 'NoBlueskyAccount' }), { status: 404 }));
    await expect(
      run(
        service,
        'bskyRead',
        createCtx({ nsid: 'chat.bsky.convo.listConvos' }, () => null)
      )
    ).rejects.toMatchObject({ code: 404, type: 'NO_BLUESKY_ACCOUNT' });
    global.fetch = jest.fn(async () => new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 }));
    await expect(
      run(
        service,
        'bskyRead',
        createCtx({ nsid: 'chat.bsky.convo.listConvos' }, () => null)
      )
    ).rejects.toMatchObject({ code: 503 });
  });

  it('is unavailable without a sidecar token', async () => {
    const service = createService();
    service.settings = { ...service.settings, sidecarUrl: 'http://sidecar:8080', sidecarToken: '' };
    await expect(
      run(
        service,
        'bskyRead',
        createCtx({ nsid: 'chat.bsky.convo.listConvos' }, () => null)
      )
    ).rejects.toMatchObject({ code: 503 });
  });
});

describe('the owner’s own Bluesky identity', () => {
  const DID = 'did:plc:abcdefghijklmnopqrstuvwx';

  it('answers the DID and handle from the owner’s binding, with read:chat', async () => {
    const service = createService();
    const ctx = createCtx({}, async (action, params) =>
      action === 'identitybindings.getByCanonicalAccountId' && params.canonicalAccountId === ALICE
        ? { atprotoDid: DID, atprotoHandle: 'Alice.Example.com' }
        : null
    );
    await expect(run(service, 'identity', ctx)).resolves.toEqual({ did: DID, handle: 'alice.example.com' });
    expect(ctx.call).toHaveBeenCalledWith('user-settings-api.delegatedAccess', {
      permissions: ['read:chat', 'write:chat']
    });
  });

  it('answers null for no binding, a failed look-up or a value that is not a DID', async () => {
    const service = createService();
    for (const answer of [
      async () => null,
      async () => {
        throw new Error('down');
      },
      async () => ({ atprotoDid: 'https://evil.example', atprotoHandle: 'alice.example.com' })
    ]) {
      await expect(run(service, 'identity', createCtx({}, answer))).resolves.toEqual({ did: null, handle: null });
    }
  });

  it('refuses an anonymous caller', async () => {
    const service = createService();
    await expect(
      run(
        service,
        'identity',
        createCtx({}, async () => null, { webId: 'anon' })
      )
    ).rejects.toMatchObject({ code: 401 });
  });
});
