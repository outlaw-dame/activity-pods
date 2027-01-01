'use strict';

const ORIGIN = 'https://pods.example';
const previousHomeUrl = process.env.SEMAPPS_HOME_URL;
beforeAll(() => {
  process.env.SEMAPPS_HOME_URL = `${ORIGIN}/`;
});
afterAll(() => {
  if (previousHomeUrl === undefined) delete process.env.SEMAPPS_HOME_URL;
  else process.env.SEMAPPS_HOME_URL = previousHomeUrl;
});

const {
  planSharedInboxRecipients,
  localOwnerOf,
  isSharedInboxEnabled,
  describeSignature,
  sharedInboxUrlOverride
} = require('../utils/activitypub-shared-inbox.mts');
const { presentActivityStreamsActor } = require('../utils/activitypub-main-key.mts');
const { ActivityPubSharedInboxService } = require('../services/activitypub-shared-inbox.service.mts');

const SENDER = 'https://remote.example/users/bob';
const SENDER_FOLLOWERS = `${SENDER}/followers`;
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';

/** What signature.verifyHttpSignature answers. */
interface SignatureVerdict {
  isValid: boolean;
  actorUri?: string;
  keysUnavailable?: boolean;
}

interface MakeServiceOptions {
  followers?: string[];
  verify?: SignatureVerdict | ((params: { signAs?: string | null }) => SignatureVerdict);
  failInbox?: string | null;
  flaky?: string[];
  noAccount?: string[];
  headers?: Record<string, string>;
}

/** The read-the-body middleware the service puts first on its POST / route. */
type BodyReader = (req: unknown, res: null, next: jest.Mock) => void;

describe('which Pods an activity sent to the shared inbox is for', () => {
  test('a followers-only post goes to the sender’s local followers', () => {
    const plan = planSharedInboxRecipients(
      {
        type: 'Create',
        actor: SENDER,
        to: [SENDER_FOLLOWERS],
        object: { id: 'https://remote.example/n/1', type: 'Note' }
      },
      SENDER,
      SENDER_FOLLOWERS,
      ORIGIN
    );
    expect(plan).toEqual({ candidateActors: [], includeSenderFollowers: true });
  });

  test('a public post addressed to no one here and no followers goes to nobody', () => {
    const plan = planSharedInboxRecipients(
      { type: 'Create', actor: SENDER, to: [PUBLIC], object: { id: 'https://remote.example/n/2', type: 'Note' } },
      SENDER,
      SENDER_FOLLOWERS,
      ORIGIN
    );
    expect(plan).toEqual({ candidateActors: [], includeSenderFollowers: false });
  });

  test('a delete of the sender’s own post, addressed only to the public as Mastodon sends it, goes to their followers', () => {
    const del = (object: unknown) =>
      planSharedInboxRecipients({ type: 'Delete', actor: SENDER, to: [PUBLIC], object }, SENDER, SENDER_FOLLOWERS, ORIGIN);
    expect(del({ id: 'https://remote.example/n/2#tombstone', type: 'Tombstone' }).includeSenderFollowers).toBe(true);
    expect(del('https://remote.example/n/2').includeSenderFollowers).toBe(true);
    // Someone else's post is not theirs to delete.
    expect(del({ id: 'https://elsewhere.example/n/9', type: 'Tombstone' }).includeSenderFollowers).toBe(false);
    expect(del(`${ORIGIN}/alice/data/post-1`)).toEqual({ candidateActors: [`${ORIGIN}/alice`], includeSenderFollowers: false });
  });

  test('a mention or a direct message goes to the local actors it addresses, on the object too', () => {
    const plan = planSharedInboxRecipients(
      {
        type: 'Create',
        actor: SENDER,
        to: [`${ORIGIN}/alice`],
        object: {
          id: 'https://remote.example/n/3',
          type: 'Note',
          cc: [`${ORIGIN}/carol`, 'https://elsewhere.example/dan']
        }
      },
      SENDER,
      SENDER_FOLLOWERS,
      ORIGIN
    );
    expect(plan.candidateActors.sort()).toEqual([`${ORIGIN}/alice`, `${ORIGIN}/carol`]);
    expect(plan.includeSenderFollowers).toBe(false);
  });

  test('a like, a boost or a reply of a local post reaches its owner; a follow reaches the followed actor', () => {
    expect(
      planSharedInboxRecipients(
        { type: 'Like', actor: SENDER, object: `${ORIGIN}/alice/data/post-1` },
        SENDER,
        null,
        ORIGIN
      ).candidateActors
    ).toEqual([`${ORIGIN}/alice`]);
    expect(
      planSharedInboxRecipients({ type: 'Follow', actor: SENDER, object: `${ORIGIN}/carol` }, SENDER, null, ORIGIN)
        .candidateActors
    ).toEqual([`${ORIGIN}/carol`]);
    expect(
      planSharedInboxRecipients(
        {
          type: 'Create',
          actor: SENDER,
          to: [PUBLIC],
          object: { id: 'https://remote.example/n/4', type: 'Note', inReplyTo: `${ORIGIN}/dana/data/post-9` }
        },
        SENDER,
        null,
        ORIGIN
      ).candidateActors
    ).toEqual([`${ORIGIN}/dana`]);
    expect(
      planSharedInboxRecipients(
        { type: 'Undo', actor: SENDER, object: { type: 'Follow', actor: SENDER, object: `${ORIGIN}/erin` } },
        SENDER,
        null,
        ORIGIN
      ).candidateActors
    ).toEqual([`${ORIGIN}/erin`]);
  });

  test("the sender's own Update, Delete or Move of itself goes to its local followers", () => {
    for (const type of ['Update', 'Delete', 'Move']) {
      expect(
        planSharedInboxRecipients({ type, actor: SENDER, to: [PUBLIC], object: SENDER }, SENDER, null, ORIGIN)
          .includeSenderFollowers
      ).toBe(true);
    }
  });

  test('the followers collection is recognised even when the actor document could not be read', () => {
    expect(
      planSharedInboxRecipients(
        { type: 'Announce', actor: SENDER, cc: [SENDER_FOLLOWERS], object: 'x' },
        SENDER,
        null,
        ORIGIN
      ).includeSenderFollowers
    ).toBe(true);
  });

  test('localOwnerOf keeps to this provider', () => {
    expect(localOwnerOf(`${ORIGIN}/alice/data/1`, ORIGIN)).toBe(`${ORIGIN}/alice`);
    expect(localOwnerOf('https://remote.example/alice', ORIGIN)).toBeNull();
    expect(localOwnerOf(`${ORIGIN}/`, ORIGIN)).toBeNull();
  });
});

describe('actor documents advertise the shared inbox', () => {
  const actor = () => ({
    '@context': ['https://www.w3.org/ns/activitystreams'],
    id: `${ORIGIN}/alice`,
    type: 'Person',
    inbox: `${ORIGIN}/alice/inbox`
  });

  test('a local actor gets endpoints.sharedInbox at the provider', () => {
    expect(presentActivityStreamsActor(actor()).endpoints).toEqual({ sharedInbox: `${ORIGIN}/inbox` });
  });

  test('existing endpoints are kept and an existing sharedInbox is not replaced', () => {
    const withEndpoints = { ...actor(), endpoints: { oauthTokenEndpoint: `${ORIGIN}/token` } };
    expect(presentActivityStreamsActor(withEndpoints).endpoints).toEqual({
      oauthTokenEndpoint: `${ORIGIN}/token`,
      sharedInbox: `${ORIGIN}/inbox`
    });
    const already = { ...actor(), endpoints: { sharedInbox: `${ORIGIN}/other` } };
    expect(presentActivityStreamsActor(already).endpoints.sharedInbox).toBe(`${ORIGIN}/other`);
  });

  test('a remote actor gets none, and the kill switch turns it off', () => {
    expect(presentActivityStreamsActor({ ...actor(), id: SENDER, inbox: `${SENDER}/inbox` }).endpoints).toBeUndefined();
    process.env.APDM_SHARED_INBOX = 'false';
    try {
      expect(isSharedInboxEnabled()).toBe(false);
      expect(presentActivityStreamsActor(actor()).endpoints).toBeUndefined();
    } finally {
      delete process.env.APDM_SHARED_INBOX;
    }
  });
});

describe('the shared inbox can be the federation sidecar', () => {
  const actor = () => ({ id: `${ORIGIN}/alice`, type: 'Person', inbox: `${ORIGIN}/alice/inbox` });

  test('APDM_SHARED_INBOX_URL names the sidecar for local actors', () => {
    process.env.APDM_SHARED_INBOX_URL = 'https://sidecar.example/sharedInbox';
    try {
      expect(presentActivityStreamsActor(actor()).endpoints).toEqual({
        sharedInbox: 'https://sidecar.example/sharedInbox'
      });
    } finally {
      delete process.env.APDM_SHARED_INBOX_URL;
    }
  });

  test("an unusable value falls back to the Pod's own /inbox", () => {
    for (const value of [
      'http://sidecar.example/sharedInbox',
      'https://sidecar.example/other',
      'https://user:pw@sidecar.example/inbox',
      'https://sidecar.example/inbox?x=1',
      'not a url',
      ''
    ]) {
      expect(sharedInboxUrlOverride({ APDM_SHARED_INBOX_URL: value })).toBeNull();
    }
    expect(sharedInboxUrlOverride({ APDM_SHARED_INBOX_URL: 'http://localhost:8080/inbox' })).toBe(
      'http://localhost:8080/inbox'
    );
    process.env.APDM_SHARED_INBOX_URL = 'https://sidecar.example/other';
    try {
      expect(presentActivityStreamsActor(actor()).endpoints).toEqual({ sharedInbox: `${ORIGIN}/inbox` });
    } finally {
      delete process.env.APDM_SHARED_INBOX_URL;
    }
  });

  test('the kill switch still wins', () => {
    process.env.APDM_SHARED_INBOX_URL = 'https://sidecar.example/sharedInbox';
    process.env.APDM_SHARED_INBOX = 'false';
    try {
      expect(presentActivityStreamsActor(actor()).endpoints).toBeUndefined();
    } finally {
      delete process.env.APDM_SHARED_INBOX_URL;
      delete process.env.APDM_SHARED_INBOX;
    }
  });
});

describe('POST /inbox', () => {
  function makeService({
    followers = [],
    verify = { isValid: true, actorUri: SENDER },
    failInbox = null,
    flaky = [],
    noAccount = [],
    headers = { host: 'pods.example', signature: `keyId="${SENDER}#main-key",signature="x"` }
  }: MakeServiceOptions = {}) {
    // Moleculer action params: each action takes its own shape.
    const calls: { action: string; params: any }[] = [];
    const ctx: {
      params: unknown;
      meta: { rawBody: string; originalHeaders: Record<string, string>; $statusCode?: number };
      call: jest.Mock;
    } = {
      params: {},
      meta: { rawBody: '{}', originalHeaders: headers },
      call: jest.fn(async (action, params) => {
        calls.push({ action, params });
        if (action === 'signature.verifyDigest') return true;
        if (action === 'signature.verifyHttpSignature') return typeof verify === 'function' ? verify(params) : verify;
        if (action === 'activitypub.actor.get') return { id: SENDER, followers: SENDER_FOLLOWERS };
        if (action === 'ldp.resource.get') {
          const uri = params.resourceUri;
          if (flaky.includes(uri)) throw Object.assign(new Error('triplestore busy'), { code: 500 });
          if (noAccount.includes(uri)) throw Object.assign(new Error('dataset missing'), { code: 500 });
          if (!uri.startsWith(ORIGIN) || uri.endsWith('/inbox')) {
            throw Object.assign(new Error('Resource not found'), { code: 404, type: 'NOT_FOUND' });
          }
          return { id: uri, type: 'Person', inbox: `${uri}/inbox` };
        }
        if (action === 'auth.account.findByWebId') {
          return noAccount.includes(params.webId) ? null : { webId: params.webId };
        }
        if (action === 'local-follow-index.followersOf') return followers;
        if (action === 'local-follow-index.forget') return undefined;
        if (action === 'activitypub.inbox.post') {
          if (params.collectionUri === failInbox) throw Object.assign(new Error('boom'), { code: 500 });
          return undefined;
        }
        throw new Error(`unexpected ${action}`);
      })
    };
    const service = {
      settings: { baseUrl: ORIGIN, origin: ORIGIN },
      logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
      ...ActivityPubSharedInboxService.methods
    };
    for (const [name, fn] of Object.entries(
      ActivityPubSharedInboxService.methods as Record<string, (...args: unknown[]) => unknown>
    )) {
      service[name] = fn.bind(service);
    }
    const receive = (activity: Record<string, unknown>) => {
      ctx.params = activity;
      return ActivityPubSharedInboxService.actions.receive.handler.call(service, ctx);
    };
    const posted = () =>
      calls.filter(call => call.action === 'activitypub.inbox.post').map(call => call.params.collectionUri);
    return { receive, posted, ctx, service };
  }

  const followersPost = {
    id: 'https://remote.example/activities/1',
    type: 'Create',
    actor: SENDER,
    to: [SENDER_FOLLOWERS],
    object: { id: 'https://remote.example/notes/1', type: 'Note', content: 'hi' }
  };

  test('asks the sidecar before it takes an activity: dropped when refused, sent again when nobody can say', async () => {
    const { setServerBlocks } = require('../utils/server-blocks.mts');
    const screen = jest.fn(async (): Promise<unknown> => ({ accepted: false, by: 'spam' }));
    setServerBlocks({ screen });
    try {
      const refused = makeService({ followers: [`${ORIGIN}/alice`] });
      await expect(refused.receive(followersPost)).resolves.toEqual({ accepted: true, recipients: 0 });
      expect(refused.posted()).toEqual([]);
      expect(refused.ctx.meta.$statusCode).toBe(202);
      expect(screen).toHaveBeenCalledWith(expect.objectContaining({ id: followersPost.id }), SENDER);
      screen.mockResolvedValueOnce({ unavailable: true });
      await expect(makeService({ followers: [`${ORIGIN}/alice`] }).receive(followersPost)).rejects.toMatchObject({ code: 503 });
    } finally {
      setServerBlocks(null);
    }
  });

  test('one copy is written once to each local follower’s inbox, and remote followers are left out', async () => {
    const { receive, posted, ctx } = makeService({
      followers: [`${ORIGIN}/alice`, `${ORIGIN}/bob`, 'https://elsewhere.example/zed']
    });
    await expect(receive(followersPost)).resolves.toEqual({ accepted: true, recipients: 2, failed: 0 });
    expect(posted().sort()).toEqual([`${ORIGIN}/alice/inbox`, `${ORIGIN}/bob/inbox`]);
    expect(ctx.meta.$statusCode).toBe(202);
  });

  test('a follower whose Pod is gone is skipped and dropped from the index', async () => {
    const { receive, posted, ctx } = makeService({ followers: [`${ORIGIN}/alice`, `${ORIGIN}/gone/inbox`] });
    await expect(receive(followersPost)).resolves.toEqual({ accepted: true, recipients: 1, failed: 0 });
    expect(posted()).toEqual([`${ORIGIN}/alice/inbox`]);
    expect(ctx.call).toHaveBeenCalledWith('local-follow-index.forget', {
      remoteActorUri: SENDER,
      localActorUri: `${ORIGIN}/gone/inbox`
    });
  });

  test('a Pod with no account left is dropped too', async () => {
    const { receive, posted, ctx } = makeService({
      followers: [`${ORIGIN}/alice`, `${ORIGIN}/deleted`],
      noAccount: [`${ORIGIN}/deleted`]
    });
    await expect(receive(followersPost)).resolves.toMatchObject({ recipients: 1 });
    expect(posted()).toEqual([`${ORIGIN}/alice/inbox`]);
    expect(ctx.call).toHaveBeenCalledWith('local-follow-index.forget', {
      remoteActorUri: SENDER,
      localActorUri: `${ORIGIN}/deleted`
    });
  });

  test('a Pod that cannot be read just now is kept in the index and the sender is asked to retry', async () => {
    const { receive, posted, ctx } = makeService({
      followers: [`${ORIGIN}/alice`, `${ORIGIN}/bob`],
      flaky: [`${ORIGIN}/bob`]
    });
    await expect(receive(followersPost)).rejects.toMatchObject({ code: 503, type: 'RECIPIENT_UNAVAILABLE' });
    expect(posted()).toEqual([]);
    expect(ctx.call).not.toHaveBeenCalledWith('local-follow-index.forget', expect.anything());
  });

  test('a mentioned local actor that cannot be read just now asks the sender to retry', async () => {
    const { receive } = makeService({ flaky: [`${ORIGIN}/carol`] });
    await expect(receive({ ...followersPost, to: [`${ORIGIN}/carol`] })).rejects.toMatchObject({ code: 503 });
  });

  test('a public post for no one here is accepted and written nowhere', async () => {
    const { receive, posted } = makeService();
    await expect(receive({ ...followersPost, to: [PUBLIC] })).resolves.toEqual({ accepted: true, recipients: 0 });
    expect(posted()).toEqual([]);
  });

  test('a bad signature, or a copy signed by someone other than its actor, is refused', async () => {
    await expect(makeService({ verify: { isValid: false } }).receive(followersPost)).rejects.toMatchObject({
      code: 401
    });
    await expect(
      makeService({ verify: { isValid: true, actorUri: 'https://relay.example/actor' } }).receive(followersPost)
    ).rejects.toMatchObject({ code: 401 });
  });

  test('a sender whose server refuses unsigned fetches is checked with a key fetched as the Pod addressed', async () => {
    const asked: (string | null | undefined)[] = [];
    const { receive, posted } = makeService({
      verify: params => {
        asked.push(params.signAs);
        return { isValid: true, actorUri: SENDER };
      }
    });
    await receive({ ...followersPost, to: [`${ORIGIN}/alice`] });
    expect(asked).toEqual([`${ORIGIN}/alice`]);
    expect(posted()).toEqual([`${ORIGIN}/alice/inbox`]);
  });

  test('with no Pod addressed, a key no one could fetch is fetched again as a local follower of the sender', async () => {
    const asked: (string | null | undefined)[] = [];
    const { receive, posted } = makeService({
      followers: [`${ORIGIN}/bob`],
      verify: params => {
        asked.push(params.signAs);
        return params.signAs ? { isValid: true, actorUri: SENDER } : { isValid: false, keysUnavailable: true };
      }
    });
    await receive(followersPost);
    expect(asked).toEqual([null, `${ORIGIN}/bob`]);
    expect(posted()).toEqual([`${ORIGIN}/bob/inbox`]);
  });

  test('a signature that is wrong, or a refusal when a Pod already signed the fetch, gets no second try', async () => {
    for (const [activity, result] of [
      [followersPost, { isValid: false }],
      [
        { ...followersPost, to: [`${ORIGIN}/alice`] },
        { isValid: false, keysUnavailable: true }
      ]
    ] satisfies [Record<string, unknown>, SignatureVerdict][]) {
      const asked: (string | null | undefined)[] = [];
      const { receive, ctx } = makeService({
        followers: [`${ORIGIN}/bob`],
        verify: params => {
          asked.push(params.signAs);
          return result;
        }
      });
      await expect(receive(activity)).rejects.toMatchObject({ code: 401 });
      expect(asked).toHaveLength(1);
      expect(ctx.call.mock.calls.map(([action]) => action)).not.toContain('activitypub.inbox.post');
    }
  });

  test('a refused delivery is logged with why, and never with the signature or the body', async () => {
    const headers = {
      host: 'pods.example',
      digest: 'SHA-256=abc',
      signature: `keyId="${SENDER}#main-key",algorithm="rsa-sha256",headers="(request-target) host date digest",signature="SECRETSIG"`
    };
    const { receive, service } = makeService({ headers, verify: { isValid: false, keysUnavailable: true } });
    await expect(receive({ ...followersPost, to: [`${ORIGIN}/alice`] })).rejects.toMatchObject({ code: 401 });
    expect(service.logger.warn).toHaveBeenCalledWith('[SharedInbox] Refused a delivery', {
      reason: 'signer_key_unavailable',
      signedKeyFetch: true,
      scheme: 'cavage',
      keyIdHost: 'remote.example',
      senderHost: 'remote.example',
      activityType: 'Create',
      algorithm: 'rsa-sha256',
      signedHeaders: '(request-target) host date digest',
      hasDigest: true,
      hasContentDigest: false,
      forwardedHost: false
    });
    const logged = JSON.stringify(service.logger.warn.mock.calls);
    expect(logged).not.toContain('SECRETSIG');
    expect(logged).not.toContain('abc');
    expect(logged).not.toContain('hi');
  });

  test('a signature that does not check out is logged apart from a key that could not be fetched', async () => {
    const { receive, service } = makeService({ verify: { isValid: false } });
    await expect(receive(followersPost)).rejects.toMatchObject({ code: 401 });
    expect(service.logger.warn.mock.calls[0][1]).toMatchObject({
      reason: 'signature_not_verified',
      signedKeyFetch: false
    });
  });

  test('no Pod signs a fetch for a keyId on another server than the sender', async () => {
    const asked: (string | null | undefined)[] = [];
    const { receive } = makeService({
      followers: [`${ORIGIN}/bob`],
      headers: { host: 'pods.example', signature: 'keyId="https://elsewhere.example/key",signature="x"' },
      verify: params => {
        asked.push(params.signAs);
        return { isValid: false, keysUnavailable: true };
      }
    });
    await expect(receive({ ...followersPost, to: [`${ORIGIN}/alice`] })).rejects.toMatchObject({ code: 401 });
    expect(asked).toEqual([null]);
  });

  test('an RFC 9421 signature names its key in Signature-Input, and a key on the sender’s server is fetched as the Pod addressed', async () => {
    for (const [keyid, expected] of [
      [`${SENDER}#main-key`, [`${ORIGIN}/alice`]],
      ['https://elsewhere.example/key', [null]]
    ]) {
      const asked: (string | null | undefined)[] = [];
      const { receive } = makeService({
        headers: {
          host: 'pods.example',
          'signature-input': `sig1=("@method" "@target-uri" "content-digest");created=1;keyid="${keyid}"`,
          signature: 'sig1=:AAAA:'
        },
        verify: params => {
          asked.push(params.signAs);
          return { isValid: false, keysUnavailable: true };
        }
      });
      await expect(receive({ ...followersPost, to: [`${ORIGIN}/alice`] })).rejects.toMatchObject({ code: 401 });
      expect(asked).toEqual(expected);
    }
  });

  test('an activity id on another server than its actor is refused', async () => {
    await expect(
      makeService().receive({ ...followersPost, id: 'https://other.example/activities/1' })
    ).rejects.toMatchObject({ code: 400 });
  });

  test('each copy is written in the dataset of its own Pod, whichever Pod was read last', async () => {
    const { receive, ctx } = makeService({ followers: [`${ORIGIN}/alice`, `${ORIGIN}/bob`] });
    const datasets: Record<string, unknown> = {};
    const answer = ctx.call;
    // As Moleculer does: a call starts from the caller's meta, and its meta is merged back when it ends.
    ctx.call = jest.fn(async (action, params, opts) => {
      const meta = { ...ctx.meta, ...opts?.meta };
      if (action === 'activitypub.inbox.post') datasets[params.collectionUri] = meta.dataset;
      const result = await answer(action, params, opts);
      Object.assign(ctx.meta, meta);
      return result;
    });
    await receive(followersPost);
    expect(datasets).toEqual({ [`${ORIGIN}/alice/inbox`]: 'alice', [`${ORIGIN}/bob/inbox`]: 'bob' });
  });

  test('one failing Pod does not stop the others; all failing asks the sender to retry', async () => {
    const some = makeService({ followers: [`${ORIGIN}/alice`, `${ORIGIN}/bob`], failInbox: `${ORIGIN}/bob/inbox` });
    await expect(some.receive(followersPost)).resolves.toMatchObject({ recipients: 2, failed: 1 });

    const all = makeService({ followers: [`${ORIGIN}/bob`], failInbox: `${ORIGIN}/bob/inbox` });
    await expect(all.receive(followersPost)).rejects.toMatchObject({ code: 500 });
  });
});

describe('reading the body', () => {
  const { EventEmitter } = require('events');
  function request(contentType: string, body?: string) {
    const req = new EventEmitter();
    req.headers = { 'content-type': contentType };
    req.destroy = jest.fn();
    req.$params = {};
    req.$ctx = { meta: {} };
    return {
      req,
      send: () => {
        if (body !== undefined) req.emit('data', Buffer.from(body));
        req.emit('end');
      }
    };
  }
  const middleware = () => {
    const route: { route: { aliases: Record<string, [unknown, BodyReader]> } | null } = { route: null };
    const service = { settings: { origin: ORIGIN, baseUrl: ORIGIN }, logger: { info() {}, warn() {} } };
    const broker = {
      call: jest.fn(async (_action, params) => {
        route.route = params.route;
      })
    };
    return ActivityPubSharedInboxService.started
      .call({ ...service, broker })
      .then(() => route.route!.aliases['POST /']![1]);
  };

  test('takes activity+json and JSON-LD with the ActivityStreams profile, keeping the raw bytes', async () => {
    const read = await middleware();
    for (const type of [
      'application/activity+json',
      'application/ld+json; profile="https://www.w3.org/ns/activitystreams"'
    ]) {
      const { req, send } = request(type, '{"type":"Create","id":"x"}');
      const next = jest.fn();
      read(req, null, next);
      send();
      expect(next).toHaveBeenCalledWith();
      expect(req.$params).toEqual({ type: 'Create', id: 'x' });
      expect(req.$ctx.meta.rawBody).toBe('{"type":"Create","id":"x"}');
    }
  });

  test('refuses other media types, non-JSON and arrays', async () => {
    const read = await middleware();
    const cases: [type: string, body: string, code: number][] = [
      ['text/html', '<p>', 415],
      ['application/activity+json', 'not json', 400],
      ['application/activity+json', '[1]', 400]
    ];
    for (const [type, body, code] of cases) {
      const { req, send } = request(type, body);
      const next = jest.fn();
      read(req, null, next);
      send();
      expect(next.mock.calls[0][0]).toMatchObject({ code });
    }
  });
});

describe('deliverVerified (from the sidecar)', () => {
  test('refuses an actor mismatch and an id on another server, and fans out otherwise', async () => {
    const handler = ActivityPubSharedInboxService.actions.deliverVerified.handler;
    const fanOut = jest.fn().mockResolvedValue({ accepted: true, recipients: 1, failed: 0 });
    const self = { fanOut };
    const sender = 'https://remote.example/users/alice';
    const ok = { params: { activity: { id: 'https://remote.example/a/1', actor: sender }, verifiedActorUri: sender } };
    await expect(handler.call(self, ok)).resolves.toEqual({ accepted: true, recipients: 1, failed: 0 });

    const mismatch = {
      params: {
        activity: { id: 'https://remote.example/a/2', actor: 'https://remote.example/users/bob' },
        verifiedActorUri: sender
      }
    };
    await expect(handler.call(self, mismatch)).rejects.toMatchObject({ code: 400 });

    const foreign = {
      params: { activity: { id: 'https://other.example/a/3', actor: sender }, verifiedActorUri: sender }
    };
    await expect(handler.call(self, foreign)).rejects.toMatchObject({ code: 400 });
    expect(fanOut).toHaveBeenCalledTimes(1);
  });

  test('accepts the sidecar origin-confirmed Update and Delete of a post on the author server, and nothing else so named', async () => {
    const handler = ActivityPubSharedInboxService.actions.deliverVerified.handler;
    const fanOut = jest.fn().mockResolvedValue({ accepted: true, recipients: 1, failed: 0 });
    const self = { fanOut };
    const sender = 'https://remote.example/users/alice';
    const id = `urn:fedify-sidecar:origin-reconcile:${'a'.repeat(64)}`;
    const call = (activity: Record<string, unknown>) =>
      handler.call(self, { params: { activity: { actor: sender, ...activity }, verifiedActorUri: sender } });

    await expect(
      call({ id, type: 'Update', object: { id: 'https://remote.example/notes/1', type: 'Note' } })
    ).resolves.toMatchObject({ accepted: true });
    await expect(call({ id, type: 'Delete', object: 'https://remote.example/notes/1' })).resolves.toMatchObject({
      accepted: true
    });

    // A post on another server, another type, or a malformed id: refused as before.
    await expect(call({ id, type: 'Update', object: { id: 'https://other.example/notes/1' } })).rejects.toMatchObject({
      code: 400
    });
    await expect(call({ id, type: 'Create', object: { id: 'https://remote.example/notes/1' } })).rejects.toMatchObject({
      code: 400
    });
    await expect(
      call({ id: 'urn:fedify-sidecar:origin-reconcile:xyz', type: 'Update', object: 'https://remote.example/notes/1' })
    ).rejects.toMatchObject({ code: 400 });
    await expect(
      call({ id: `urn:other:${'a'.repeat(64)}`, type: 'Update', object: 'https://remote.example/notes/1' })
    ).rejects.toMatchObject({ code: 400 });
    expect(fanOut).toHaveBeenCalledTimes(2);
  });
});

describe('describeSignature', () => {
  const activity = { type: 'Create', actor: SENDER };

  test('tells an RFC 9421 signature from a draft-cavage one', () => {
    expect(
      describeSignature(
        { 'Signature-Input': 'sig1=("@method");keyid="x"', Signature: 'sig1=:AAA:', 'Content-Digest': 'sha-256=:x:' },
        activity
      )
    ).toMatchObject({ scheme: 'rfc9421', hasContentDigest: true, hasDigest: false });
    expect(
      describeSignature(
        {
          'signature-input':
            'sig1=("@method" "@target-uri" "content-digest");created=1;keyid="https://remote.example/users/bob#main-key";alg="rsa-v1_5-sha256"',
          signature: 'sig1=:AAA:'
        },
        activity
      )
    ).toMatchObject({
      scheme: 'rfc9421',
      keyIdHost: 'remote.example',
      algorithm: 'rsa-v1_5-sha256',
      signedHeaders: '@method @target-uri content-digest'
    });
    expect(describeSignature({}, activity)).toMatchObject({ scheme: 'none', keyIdHost: null, algorithm: null });
  });

  test('drops header values that are not plain names, so nothing odd reaches the logs', () => {
    const described = describeSignature(
      { signature: 'keyId="not a url",algorithm="rsa\nfake log line",headers="host <script>"' },
      { type: 'Create', actor: { id: 'https://remote.example/users/bob' } }
    );
    expect(described).toMatchObject({
      keyIdHost: null,
      algorithm: null,
      signedHeaders: null,
      senderHost: 'remote.example'
    });
  });
});
