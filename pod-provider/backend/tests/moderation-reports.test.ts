'use strict';

// Reports people make in an app (lib/moderation-reports.mts): where each goes is worked out on the Pod, apps see no
// more than the reporter should, moderators are told, and what could not be passed on is tried again.

const { UserSettingsApiService: definition } = require('../services/dashboard/user-settings-api.service.mts');
const reports = require('../lib/moderation-reports.mts');
const { buildServiceAuthSigningInput } = require('../lib/atproto-signing-policy.mts');

const HOME = 'https://pod.example';
const ALICE = `${HOME}/alice`;
const APP = 'https://paper.example/app';
const ALICE_DID = `did:plc:${'a'.repeat(24)}`;
const BOB_DID = `did:plc:${'b'.repeat(24)}`;
const STRANGER = `did:plc:${'c'.repeat(24)}`;
const LINKED = `did:plc:${'d'.repeat(24)}`;
const BLUESKY = 'did:plc:ar7c4by46qjdydhdevvrndac';
const CID = `bafyrei${'a'.repeat(52)}`;

type Json = Record<string, any>;

function setup({ allowed = true, limited = false }: { allowed?: boolean; limited?: boolean } = {}) {
  const service: Json = {
    settings: {
      auditLogMaxEntries: 500,
      blueskyDefaultLabelerDid: BLUESKY,
      mrfAdminBaseUrl: 'http://sidecar',
      mrfAdminToken: 'token',
      mrfTimeoutMs: 1000
    },
    providerActors: new Set(['moderator']),
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    _auditLog: [],
    _moderationCases: [],
    _moderationCaseOperationChains: new Map(),
    ...definition.methods,
    saveProviderData: jest.fn().mockResolvedValue(undefined),
    recordAuditEvent: jest.fn(),
    requireDelegatedModerationAccess: jest.fn(async () => {
      if (!allowed) throw Object.assign(new Error('Forbidden'), { code: 403 });
      return { ownerWebId: ALICE, clientId: APP };
    }),
    resolveCanonicalAccountId: jest.fn(async () => ALICE),
    publishCanonicalModerationReport: jest.fn(async () => ({ ok: true, canonicalIntentId: 'intent' }))
  };
  const calls: [string, Json][] = [];
  const call = jest.fn(async (action: string, params: Json) => {
    calls.push([action, params]);
    if (action === 'identitybindings.getByCanonicalAccountId') {
      if (params.canonicalAccountId === `${HOME}/moderator`)
        return { canonicalAccountId: `${HOME}/moderator`, atprotoDid: LINKED, atprotoSource: 'external' };
      if (params.canonicalAccountId !== ALICE) return null;
      return {
        canonicalAccountId: ALICE,
        activityPubActorUri: ALICE,
        atprotoDid: ALICE_DID,
        atprotoHandle: 'alice.example'
      };
    }
    if (action === 'identitybindings.getByDid') {
      if (params.atprotoDid === BOB_DID)
        return { canonicalAccountId: `${HOME}/bob`, webId: `${HOME}/bob`, atprotoDid: BOB_DID };
      if (params.atprotoDid === LINKED)
        return { canonicalAccountId: `${HOME}/eve`, atprotoDid: LINKED, atprotoSource: 'external' };
      if (params.atprotoDid === ALICE_DID) return { canonicalAccountId: ALICE, webId: ALICE, atprotoDid: ALICE_DID };
      return null;
    }
    if (action === 'rate-limiter.check') return { allowed: !limited };
    return null;
  });
  const report = (subject: Json, extra: Json = {}) =>
    definition.actions.createAppReport.call(service, {
      params: { subject, category: 'harassment', ...extra },
      meta: { webId: APP, impersonatedUser: ALICE },
      call
    });
  const read = (action: string, params: Json = {}) =>
    definition.actions[action].call(service, { params, meta: { webId: APP, impersonatedUser: ALICE }, call });
  return { service, call, calls, report, read };
}

describe('reports from an app', () => {
  const home = process.env.SEMAPPS_HOME_URL;
  beforeAll(() => {
    process.env.SEMAPPS_HOME_URL = `${HOME}/`;
  });
  afterAll(() => {
    if (home === undefined) delete process.env.SEMAPPS_HOME_URL;
    else process.env.SEMAPPS_HOME_URL = home;
  });
  afterEach(() => jest.restoreAllMocks());

  test.each([
    [
      'an account on another fediverse server',
      { kind: 'account', uri: 'https://mastodon.example/users/bob' },
      'ap',
      { kind: 'server', host: 'mastodon.example', state: 'sending' }
    ],
    [
      'a fediverse post',
      { kind: 'post', uri: 'https://mastodon.example/notes/1', account: 'https://mastodon.example/users/bob' },
      'ap',
      { kind: 'server', host: 'mastodon.example', state: 'sending' }
    ],
    ['a Bluesky account', { kind: 'account', uri: STRANGER }, 'at', { kind: 'bluesky', state: 'sending' }],
    [
      'a Bluesky post',
      { kind: 'post', uri: `at://${STRANGER}/app.bsky.feed.post/3k`, cid: CID },
      'at',
      { kind: 'bluesky', state: 'sending' }
    ],
    [
      'a Bluesky account kept elsewhere by someone here',
      { kind: 'account', uri: LINKED },
      'at',
      { kind: 'bluesky', state: 'sending' }
    ],
    ['an account here', { kind: 'account', uri: `${HOME}/bob` }, 'local', null],
    ['an account here, by its DID', { kind: 'account', uri: BOB_DID }, 'local', null],
    [
      'the Bluesky copy of a post made here',
      { kind: 'post', uri: `at://${BOB_DID}/app.bsky.feed.post/3k` },
      'local',
      null
    ]
  ])('%s goes where it belongs', async (_name, subject, protocol, to) => {
    const { service, report } = setup();
    // What an app claims about it changes nothing.
    const { data, duplicate } = await report({ ...subject, authoritativeProtocol: 'local', webId: ALICE });
    expect(duplicate).toBe(false);
    expect(data.to).toEqual(to ? [{ kind: 'moderators' }, to] : [{ kind: 'moderators' }]);
    const [entry] = service._moderationCases;
    expect(entry.subject.authoritativeProtocol).toBe(protocol);
    expect(entry.requestedForwarding).toEqual({ remote: protocol !== 'local' });
    expect(entry.category).toBe('harassment');
    expect(entry.reporter.webId).toBe(ALICE);
  });

  test.each([
    [{ kind: 'feed', uri: `at://${STRANGER}/app.bsky.feed.generator/cats` }, 'feed', { kind: 'bluesky' }],
    [{ kind: 'list', uri: `at://${STRANGER}/app.bsky.graph.list/3k` }, 'list', { kind: 'bluesky' }],
    [{ kind: 'pack', uri: `at://${STRANGER}/app.bsky.graph.starterpack/3k` }, 'pack', { kind: 'bluesky' }],
    // The address says what it is, whatever the app calls it.
    [{ kind: 'post', uri: `at://${STRANGER}/app.bsky.graph.list/3k` }, 'list', { kind: 'bluesky' }],
    [{ kind: 'feed', uri: `at://${STRANGER}/app.bsky.feed.post/3k` }, 'post', { kind: 'bluesky' }],
    [{ kind: 'feed', uri: `at://${BOB_DID}/app.bsky.feed.generator/cats` }, 'feed', null],
    [
      { kind: 'pack', uri: 'https://mastodon.example/collections/1', account: 'https://mastodon.example/users/bob' },
      'pack',
      { kind: 'server', host: 'mastodon.example' }
    ],
    [{ kind: 'list', uri: `${HOME}/bob/data/people-lists/1`, account: `${HOME}/bob` }, 'list', null]
  ])('%j is kept as a %s and goes where it belongs', async (subject, kind, to) => {
    const { service, report } = setup();
    const { data } = await report(subject);
    expect(data.subject).toMatchObject({ kind, uri: subject.uri });
    expect(data.to).toEqual(to ? [{ kind: 'moderators' }, { ...to, state: 'sending' }] : [{ kind: 'moderators' }]);
    expect(service._moderationCases[0].subject.object.type).toBe(kind === 'post' ? undefined : kind);
    expect(service._moderationCases[0].subject.owner).toBeTruthy();
  });

  test('refuses a list of one’s own', async () => {
    await expect(
      setup().report({ kind: 'list', uri: `${ALICE}/data/people-lists/1`, account: ALICE })
    ).rejects.toMatchObject({ type: 'OWN_ACCOUNT' });
  });

  test('stays with the moderators here when the reporter says so', async () => {
    const { report, service } = setup();
    const { data } = await report({ kind: 'account', uri: STRANGER }, { forward: false });
    expect(data.to).toEqual([{ kind: 'moderators' }]);
    expect(service._moderationCases[0].requestedForwarding).toEqual({ remote: false });
  });

  test('takes no author who is on another server than the post', async () => {
    const { report, service } = setup();
    await report({
      kind: 'post',
      uri: 'https://mastodon.example/notes/1',
      account: 'https://innocent.example/users/bob'
    });
    expect(service._moderationCases[0].subject.owner).toBeUndefined();
    await report({ kind: 'post', uri: `at://${STRANGER}/app.bsky.feed.post/3k`, account: BOB_DID });
    expect(service._moderationCases[0].subject.owner).toEqual({ did: STRANGER });
  });

  test.each([
    [{ kind: 'account', uri: 'javascript:alert(1)' }],
    [{ kind: 'account', uri: 'alice.example' }],
    [{ kind: 'post', uri: 'at://alice.example/app.bsky.feed.post/1' }],
    [{ kind: 'post', uri: 'https://user:pass@mastodon.example/1' }],
    [{ kind: 'group', uri: 'https://mastodon.example' }],
    [{}]
  ])('refuses %j', async subject => {
    const { report, service } = setup();
    await expect(report(subject)).rejects.toMatchObject({ code: 400 });
    expect(service._moderationCases).toEqual([]);
  });

  test('refuses an unknown category, a comment too long, oneself, an app without the right, and a flood', async () => {
    const about = { kind: 'account', uri: STRANGER };
    await expect(setup().report(about, { category: 'boring' })).rejects.toMatchObject({ code: 400 });
    await expect(setup().report(about, { category: 'constructor' })).rejects.toMatchObject({ code: 400 });
    await expect(setup().report(about, { comment: 'x'.repeat(2001) })).rejects.toMatchObject({ code: 400 });
    await expect(setup().report({ kind: 'account', uri: ALICE })).rejects.toMatchObject({ type: 'OWN_ACCOUNT' });
    await expect(setup().report({ kind: 'post', uri: `at://${ALICE_DID}/app.bsky.feed.post/1` })).rejects.toMatchObject(
      { type: 'OWN_ACCOUNT' }
    );
    await expect(setup({ allowed: false }).report(about)).rejects.toMatchObject({ code: 403 });
    await expect(setup({ limited: true }).report(about)).rejects.toMatchObject({ code: 429 });
  });

  test('two presses at once make one report; after it is closed the same report is a new one', async () => {
    const { report, service } = setup();
    const about = { kind: 'account', uri: STRANGER };
    const both = await Promise.all([report(about), report(about)]);
    expect(both.map(({ duplicate }) => duplicate).sort()).toEqual([false, true]);
    expect(service.publishCanonicalModerationReport).toHaveBeenCalledTimes(1);

    await service.patchStoredModerationCase(both[0].data.id, { status: 'dismissed' });
    const again = await report(about);
    expect(again.duplicate).toBe(false);
    expect(again.data.id).not.toBe(both[0].data.id);
    expect((await report(about)).data.id).toBe(again.data.id);
  });

  test('its reporter’s app reads what became of it, without addresses, errors or names', async () => {
    const { report, read, service } = setup();
    const { data } = await report(
      { kind: 'account', uri: 'https://mastodon.example/users/bob' },
      { comment: 'Again and again' }
    );
    await service.patchStoredModerationCase(data.id, {
      status: 'resolved',
      resolvedAt: '2026-12-31T00:00:00.000Z',
      resolvedBy: `${HOME}/moderator`,
      forwarding: {
        activityPub: { status: 'failed', targetInbox: 'https://mastodon.example/inbox', lastError: 'secret detail' }
      }
    });
    service._moderationCases.push({ ...service._moderationCases[0], id: 'other', reporter: { webId: `${HOME}/bob` } });
    service._moderationCases.push({ ...service._moderationCases[0], id: 'flag', source: 'activitypub-flag' });

    const list = await read('listAppReports');
    expect(list).toEqual({
      cursor: null,
      data: [
        {
          id: data.id,
          category: 'harassment',
          comment: 'Again and again',
          status: 'resolved',
          createdAt: expect.any(String),
          closedAt: '2026-12-31T00:00:00.000Z',
          subject: {
            kind: 'account',
            uri: 'https://mastodon.example/users/bob',
            account: { uri: 'https://mastodon.example/users/bob', did: null, handle: null }
          },
          to: [{ kind: 'moderators' }, { kind: 'server', host: 'mastodon.example', state: 'failed' }]
        }
      ]
    });
    expect(await read('getAppReport', { id: data.id })).toEqual({ data: list.data[0] });
    await expect(read('getAppReport', { id: 'other' })).rejects.toMatchObject({ code: 404 });
    await expect(read('getAppReport', { id: 'flag' })).rejects.toMatchObject({ code: 404 });
  });

  test('says when Bluesky could not be told because the reporter has no account there', () => {
    const entry = {
      id: '1',
      source: 'local-user-report',
      reasonType: 'spam',
      status: 'open',
      receivedAt: new Date().toISOString(),
      requestedForwarding: { remote: true },
      subject: { kind: 'account', actor: { did: STRANGER }, authoritativeProtocol: 'at' },
      forwarding: { atproto: { status: 'skipped', skippedReason: 'reporter_atproto_identity_missing' } }
    };
    expect(reports.reportView(entry).to[1]).toEqual({ kind: 'bluesky', state: 'not-sent', why: 'no-bluesky-account' });
  });

  test('pages through the reports', async () => {
    const { report, read } = setup();
    for (const name of ['a', 'b', 'c'])
      await report({ kind: 'account', uri: `https://mastodon.example/users/${name}` });
    const first = await read('listAppReports', { limit: '2' });
    const second = await read('listAppReports', { limit: '2', cursor: first.cursor });
    expect([first.data.length, second.data.length, second.cursor]).toEqual([2, 1, null]);
    expect(new Set([...first.data, ...second.data].map((entry: Json) => entry.id)).size).toBe(3);
  });
});

describe('what keeps a report private and fair', () => {
  const home = process.env.SEMAPPS_HOME_URL;
  beforeAll(() => {
    process.env.SEMAPPS_HOME_URL = `${HOME}/`;
  });
  afterAll(() => {
    if (home === undefined) delete process.env.SEMAPPS_HOME_URL;
    else process.env.SEMAPPS_HOME_URL = home;
  });

  test('one person can’t flood another server, and its moderators here still get every report', async () => {
    const { service, report } = setup();
    const about = (name: string) => ({ kind: 'account', uri: `https://mastodon.example/users/${name}` });
    for (let i = 0; i < reports.MAX_FORWARDS_PER_ACCOUNT; i += 1) await report(about('bob'), { comment: `again ${i}` });
    const more = await report(about('bob'), { comment: 'and again' });
    expect(more.data.to).toEqual([{ kind: 'moderators' }]);
    // The same report again is still the same report.
    expect((await report(about('bob'), { comment: 'again 0' })).duplicate).toBe(true);
    expect((await report(about('carol'))).data.to).toHaveLength(2);
    for (let i = 0; i < reports.MAX_FORWARDS_PER_DAY; i += 1) await report(about(`user${i}`));
    const remote = service._moderationCases.filter((entry: Json) => entry.requestedForwarding.remote);
    expect(remote).toHaveLength(reports.MAX_FORWARDS_PER_DAY);
    expect(service._moderationCases.length).toBeGreaterThan(reports.MAX_FORWARDS_PER_DAY);
  });

  test('nobody here is named as the author of someone else’s post', async () => {
    const { service, report } = setup();
    const uri = `${HOME}/bob/data/as/note/1`;
    await report({ kind: 'post', uri, account: `${HOME}/carol` });
    expect(service._moderationCases[0].subject.owner).toBeUndefined();
    await report({ kind: 'post', uri, account: `${HOME}/bob` }, { comment: 'spam' });
    expect(service._moderationCases[0].subject.owner.webId).toBe(`${HOME}/bob`);
  });

  test('a moderator who is reported isn’t told by whom, in the cases or the log', async () => {
    const { service, report, call } = setup();
    service.providerActors = new Set([`${HOME}/moderator`]);
    await report({ kind: 'account', uri: `${HOME}/moderator` });
    await report({ kind: 'account', uri: `${HOME}/bob` });
    // Their Bluesky account, hosted elsewhere, and the bridge's copy of it.
    await report({ kind: 'account', uri: LINKED });
    await report({ kind: 'account', uri: `https://bsky.brid.gy/ap/${LINKED}` });
    service.requireProvider = jest.fn();
    const { data } = await definition.actions.listModerationCases.call(service, {
      params: {},
      meta: { webId: `${HOME}/moderator` },
      call
    });
    const reporterOf = (name: string) =>
      data.find((entry: Json) => entry.subject.actor.webId === `${HOME}/${name}`).reporter?.webId ?? null;
    expect(reporterOf('moderator')).toBeNull();
    expect(reporterOf('bob')).toBe(ALICE);
    expect(data.filter((entry: Json) => entry.reporter)).toHaveLength(1);
    expect(JSON.stringify(service.recordAuditEvent.mock.calls)).not.toContain(ALICE);
  });

  test('a moderator who is reported can’t close the case; another one can', async () => {
    const { service, report, call } = setup();
    service.requireProvider = jest.fn();
    service.mrfProxy = jest.fn();
    const close = (webId: string) =>
      definition.actions.updateModerationCaseStatus.call(service, {
        params: { id: service._moderationCases[0].id, data: { status: 'dismissed' } },
        meta: { webId },
        call
      });
    for (const subject of [
      { kind: 'account', uri: `${HOME}/moderator` },
      // Also when nobody said whose post it is.
      { kind: 'post', uri: `${HOME}/moderator/data/as/note/1` },
      { kind: 'account', uri: LINKED },
      { kind: 'post', uri: `at://${LINKED}/app.bsky.feed.post/3kabc` }
    ]) {
      await report(subject);
      await expect(close(`${HOME}/moderator`)).rejects.toMatchObject({ code: 403, type: 'MODERATION_OWN_CASE' });
      expect(service.mrfProxy).not.toHaveBeenCalled();
      // Nor by a decision about someone else that names the case, or a takedown.
      const { id } = service._moderationCases[0];
      const own = { meta: { webId: `${HOME}/moderator` }, call };
      const decide = definition.actions.applyModerationDecision.call(service, {
        ...own,
        params: { data: { action: 'label', targetAtDid: STRANGER, sourceCaseId: id } }
      });
      await expect(decide).rejects.toMatchObject({ type: 'MODERATION_OWN_CASE' });
      expect(service.mrfProxy).not.toHaveBeenCalled();
      expect(service._moderationCases[0].status).toBe('open');
      await close(`${HOME}/other`);
      // Kept here, so it doesn't take the sidecar to close it.
      expect(service._moderationCases[0]).toMatchObject({ status: 'dismissed', resolvedBy: `${HOME}/other` });
      expect(service.mrfProxy).not.toHaveBeenCalled();
    }
  });

  describe('a whole server', () => {
    const MODERATOR = `${HOME}/moderator`;
    const withRules = (service: Json, rules: Json[], mode = 'enforce') => {
      const policy = { revision: 4, mode, config: { rules } };
      service.requireProvider = jest.fn();
      service.mrfProxy = jest.fn(async (_ctx: Json, { method, body }: Json) => {
        if (method === 'PATCH') policy.config.rules = body.config.rules;
        return { data: { config: policy } };
      });
      return policy;
    };
    const decide = (service: Json, call: unknown, id: string, blocked: boolean) =>
      definition.actions.blockReportedServer.call(service, {
        params: { id, data: { blocked } },
        meta: { webId: MODERATOR },
        call
      });

    test('is reported by any address on it, and only to the moderators here', async () => {
      const { service, report } = setup();
      const { data } = await report({ kind: 'server', uri: 'https://Bad.Example/users/bo' }, { forward: true });
      expect(data.subject).toMatchObject({ kind: 'server', host: 'bad.example', uri: null });
      expect(data.to).toEqual([{ kind: 'moderators' }]);
      expect(service.publishCanonicalModerationReport).not.toHaveBeenCalled();
      expect((await report({ kind: 'server', uri: 'bad.example' })).duplicate).toBe(true);
    });

    test('has to be a server, and not this one', async () => {
      const { report } = setup();
      for (const uri of [
        'localhost',
        'https://127.0.0.1/x',
        'https://[::1]/',
        BOB_DID,
        'at://x/y',
        '',
        'a b.example'
      ]) {
        await expect(report({ kind: 'server', uri })).rejects.toMatchObject({ type: 'VALIDATION_ERROR' });
      }
      await expect(report({ kind: 'server', uri: `${HOME}/bob` })).rejects.toMatchObject({ type: 'OWN_SERVER' });
    });

    test('is blocked from its report, which settles every report about it, and unblocked again', async () => {
      const { service, report, call } = setup();
      const other = { id: 'by-hand', action: 'reject', domain: 'other.example' };
      const policy = withRules(service, [other]);
      const { data: first } = await report({ kind: 'server', uri: 'bad.example' });
      const { data: second } = await report({ kind: 'server', uri: 'bad.example' }, { category: 'spam' });
      const { data: elsewhere } = await report({ kind: 'server', uri: 'fine.example' });
      const status = (id: string) => service._moderationCases.find((entry: Json) => entry.id === id).status;

      expect(await decide(service, call, first.id, true)).toMatchObject({ settled: 2, case: { status: 'resolved' } });
      expect(policy.config.rules).toEqual([
        other,
        expect.objectContaining({ action: 'reject', domain: 'bad.example', createdBy: MODERATOR })
      ]);
      expect(service.mrfProxy.mock.calls[1][1].body.expectedRevision).toBe(4);
      expect([first, second, elsewhere].map(({ id }) => status(id))).toEqual(['resolved', 'resolved', 'open']);

      await decide(service, call, first.id, false);
      expect(policy.config.rules).toEqual([other]);
      expect(status(first.id)).toBe('open');
    });

    test('isn’t called blocked when the rules can’t be read or do nothing', async () => {
      const { service, report, call } = setup();
      const { data } = await report({ kind: 'server', uri: 'bad.example' });
      withRules(service, [], 'dry-run');
      await expect(decide(service, call, data.id, true)).rejects.toMatchObject({ type: 'SERVER_RULES_NOT_ENFORCED' });
      service.mrfProxy = jest.fn(async () => ({}));
      await expect(decide(service, call, data.id, true)).rejects.toMatchObject({ type: 'SERVER_RULES_UNAVAILABLE' });
      expect(service.mrfProxy).toHaveBeenCalledTimes(1);
      expect(service._moderationCases[0].status).toBe('open');
      service.requireProvider = jest.fn(() => {
        throw Object.assign(new Error('Forbidden'), { code: 403 });
      });
      await expect(decide(service, call, data.id, true)).rejects.toMatchObject({ code: 403 });
    });
  });

  test('says when a server has no inbox of its own to report to', () => {
    const { to } = reports.reportView({
      id: 'x',
      source: 'local-user-report',
      reasonType: 'spam',
      status: 'open',
      receivedAt: '2026-12-31T12:00:00.000Z',
      requestedForwarding: { remote: true },
      subject: {
        kind: 'account',
        actor: { activityPubActorUri: 'https://tiny.example/me' },
        authoritativeProtocol: 'ap'
      },
      forwarding: { activityPub: { status: 'skipped', skippedReason: 'no_server_inbox' } }
    });
    expect(to[1]).toEqual({ kind: 'server', host: 'tiny.example', state: 'not-sent', why: 'no-admin-inbox' });
  });

  test('a report nobody could pass on doesn’t stay on its way for good', () => {
    const entry = (receivedAt: string) =>
      reports.reportView(
        {
          id: 'x',
          source: 'local-user-report',
          reasonType: 'spam',
          status: 'open',
          receivedAt,
          requestedForwarding: { remote: true },
          subject: { kind: 'account', actor: { did: STRANGER }, authoritativeProtocol: 'at' },
          forwarding: { atproto: { status: 'pending' } }
        },
        Date.parse('2026-12-31T12:00:00.000Z')
      ).to[1].state;
    expect(entry('2026-12-30T12:00:00.000Z')).toBe('sending');
    expect(entry('2026-12-27T12:00:00.000Z')).toBe('failed');
  });
});

describe('the cases kept', () => {
  test('every open one stays, however many are closed', () => {
    const cases = [
      ...Array.from({ length: 10 }, (_, i) => ({ id: `closed-${i}`, status: 'dismissed' })),
      { id: 'open', status: 'open' }
    ];
    expect(reports.keptCases(cases, 3).map((entry: Json) => entry.id)).toEqual([
      'closed-0',
      'closed-1',
      'closed-2',
      'open'
    ]);
  });

  test('a flood from other servers can’t push out a report made here', () => {
    const cases = [
      ...Array.from({ length: reports.MAX_OPEN_CASES + 5 }, () => ({ status: 'open', source: 'activitypub-flag' })),
      { id: 'ours', status: 'open', source: 'local-user-report' }
    ];
    const kept = reports.keptCases(cases, 3);
    expect(kept).toHaveLength(reports.MAX_OPEN_CASES);
    expect(kept[kept.length - 1].id).toBe('ours');
  });
});

describe('the sweep', () => {
  const now = Date.parse('2026-12-31T12:00:00.000Z');
  const minutes = (n: number) => new Date(now - n * 60_000).toISOString();
  const entry = (extra: Json) => ({
    id: 'case-1',
    source: 'local-user-report',
    reasonType: 'spam',
    status: 'open',
    receivedAt: minutes(30),
    requestedForwarding: { remote: true },
    subject: { kind: 'account', actor: { did: STRANGER }, authoritativeProtocol: 'at' },
    canonicalEvent: { status: 'published' },
    ...extra
  });
  const failed = (extra: Json = {}) => ({
    forwarding: { atproto: { status: 'failed', lastAttemptAt: minutes(15), ...extra } }
  });

  test.each([
    ['a server that did not answer', failed(), 'forward'],
    ['a busy server', failed({ lastStatusCode: 503 }), 'forward'],
    ['a server that said no', failed({ lastStatusCode: 400 }), null],
    ['one tried just now', failed({ lastAttemptAt: minutes(5) }), null],
    ['an older one, tried an hour ago', { receivedAt: minutes(600), ...failed({ lastAttemptAt: minutes(60) }) }, null],
    [
      'an older one, tried four hours ago',
      { receivedAt: minutes(600), ...failed({ lastAttemptAt: minutes(240) }) },
      'forward'
    ],
    ['one from last week', { receivedAt: minutes(60 * 24 * 7), ...failed() }, null],
    ['a closed one', { status: 'dismissed', ...failed() }, null],
    ['one the reporter kept here', { requestedForwarding: { remote: false }, ...failed() }, null],
    [
      'one that never left',
      { canonicalEvent: { status: 'failed', lastError: 'down', lastAttemptAt: minutes(15) } },
      'publish'
    ],
    ['a Pod with no sidecar', { canonicalEvent: { status: 'failed', lastError: 'not_configured' } }, null],
    ['one on its way', {}, null],
    [
      'one on its way for hours, as a busy server may take',
      { receivedAt: minutes(400), forwarding: { atproto: { status: 'pending', lastAttemptAt: minutes(390) } } },
      null
    ],
    [
      'one lost on its way',
      { receivedAt: minutes(900), forwarding: { atproto: { status: 'pending', lastAttemptAt: minutes(890) } } },
      'forward'
    ],
    [
      'one handed over and never heard of again',
      { receivedAt: minutes(900), canonicalEvent: { status: 'published', lastAttemptAt: minutes(890) } },
      'publish'
    ],
    ['one the Pod stopped before handing over', { canonicalEvent: { status: 'pending' } }, 'publish']
  ])('%s', (_name, extra, due) => {
    expect(reports.retryDue(entry(extra), now)).toBe(due);
  });

  test('asks the sidecar to pass it on again', async () => {
    const { service } = setup();
    service._moderationCases = [entry(failed())];
    const fetchMock = jest.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}'));
    expect(await reports.retryReports(service, now)).toBe(1);
    expect(fetchMock.mock.calls[0]![0]).toBe('http://sidecar/internal/admin/moderation/cases/case-1/forwarding/retry');
    fetchMock.mockRestore();
  });

  test('mails each moderator once about new reports, and again only about newer ones', async () => {
    const home = process.env.SEMAPPS_HOME_URL;
    process.env.SEMAPPS_HOME_URL = HOME;
    const { service } = setup();
    service._moderationCases = [service.normalizeModerationCaseRecord({ ...entry({}), category: 'child-safety' })];
    const call = jest.fn().mockRejectedValueOnce(new Error('mail is down')).mockResolvedValue(null);
    expect(await reports.tellModerators(service, { call })).toBe(0);
    expect(await reports.tellModerators(service, { call })).toBe(1);
    expect(await reports.tellModerators(service, { call })).toBe(0);
    expect(call).toHaveBeenCalledTimes(2);
    const [action, params] = call.mock.calls[1]!;
    expect(action).toBe('mail-notifications.notify');
    expect(params.recipientUri).toBe(`${HOME}/moderator`);
    expect(params.template.title.en).toBe('Urgent: a new report is waiting');
    if (home === undefined) delete process.env.SEMAPPS_HOME_URL;
    else process.env.SEMAPPS_HOME_URL = home;
  });
});

describe('what a labeler is sent', () => {
  afterEach(() => jest.restoreAllMocks());
  const labeler = (n: number) => `did:plc:${String.fromCharCode(97 + n).repeat(24)}`;
  const answering = (reasonTypes?: string[]) =>
    jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response(JSON.stringify({ views: [{ reasonTypes }] })));

  test('the exact reason, or one the labeler takes', async () => {
    answering(['tools.ozone.report.defs#reasonMisleadingScam']);
    expect(await reports.atprotoReasonFor('scam', labeler(0))).toBe('tools.ozone.report.defs#reasonMisleadingScam');
    answering(['com.atproto.moderation.defs#reasonRude', 'com.atproto.moderation.defs#reasonOther']);
    expect(await reports.atprotoReasonFor('hate', labeler(1))).toBe('com.atproto.moderation.defs#reasonRude');
    expect(await reports.atprotoReasonFor('spam', labeler(1))).toBe('com.atproto.moderation.defs#reasonOther');
    answering(undefined);
    expect(await reports.atprotoReasonFor('spam', labeler(2))).toBe('tools.ozone.report.defs#reasonMisleadingSpam');
    jest.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('down'));
    expect(await reports.atprotoReasonFor('spam', labeler(3))).toBe('tools.ozone.report.defs#reasonMisleadingSpam');
  });

  test('a report token is signed for any labeler, by bare DID only', () => {
    const sign = (aud: string) =>
      buildServiceAuthSigningInput({
        iss: ALICE_DID,
        aud,
        lxm: 'com.atproto.moderation.createReport',
        nowSeconds: 1,
        jti: '0'.repeat(32),
        audiences: []
      });
    expect(sign(BLUESKY).signingInput).toBeTruthy();
    expect(sign('did:web:labels.example').signingInput).toBeTruthy();
    expect(() => sign(`${BLUESKY}#atproto_labeler`)).toThrow('moderation service');
    expect(() => sign('https://labels.example')).toThrow('moderation service');
  });
});
