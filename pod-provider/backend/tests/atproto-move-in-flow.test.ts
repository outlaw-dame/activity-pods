'use strict';

// Bringing an ATProto account here: signing in at the old server as an app (lib/atproto-oauth-client.mts), and the steps
// of the move with everything that can go wrong in between (lib/atproto-move-in-runner.mts).

const { createHash, createPublicKey, verify }: typeof import('node:crypto') = require('node:crypto');
const { Readable }: typeof import('node:stream') = require('node:stream');
const {
  AtprotoOAuthClient
}: typeof import('../lib/atproto-oauth-client.mts') = require('../lib/atproto-oauth-client.mts');
const {
  MoveInError,
  MoveInRunner,
  checkSignedOperation,
  credentialsForMove
}: typeof import('../lib/atproto-move-in-runner.mts') = require('../lib/atproto-move-in-runner.mts');
const {
  MOVE_IN_SCOPE,
  mayChangeIdentity,
  tidyHandle
}: typeof import('../lib/atproto-move-in.mts') = require('../lib/atproto-move-in.mts');

type State = import('../lib/atproto-move-in-runner.mts').MoveInState;
type Operation = import('../lib/atproto-signing-policy.mts').PlcSignedOperation;

const DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const PDS = 'https://pds.old.example';
const ISSUER = 'https://old.example';
const sha256url = (value: string) => createHash('sha256').update(value).digest('base64url');

/** A server that signs accounts in, as strict about proofs and nonces as the specification lets it be. */
function signInServer({
  sub = DID,
  scope = MOVE_IN_SCOPE,
  meta = {}
}: { sub?: string; scope?: string; meta?: object } = {}) {
  let challenge = '';
  let tokens = 0;
  let refreshToken = '';
  const seen: string[] = [];
  const answer = (status: number, body: unknown, headers: Record<string, string> = {}) => ({
    status,
    ok: status < 300,
    headers: { get: (name: string) => headers[name.toLowerCase()] ?? null },
    text: async () => JSON.stringify(body)
  });
  const proofOf = (url: string, method: string, headers: Record<string, string>) => {
    const [head, body, signature] = headers.dpop!.split('.') as [string, string, string];
    const { jwk, alg, typ } = JSON.parse(Buffer.from(head, 'base64url').toString());
    const claims = JSON.parse(Buffer.from(body, 'base64url').toString());
    expect({ alg, typ, d: jwk.d }).toEqual({ alg: 'ES256', typ: 'dpop+jwt', d: undefined });
    expect(claims).toMatchObject({ htm: method, htu: url.split('?')[0] });
    const key = createPublicKey({ key: jwk, format: 'jwk' });
    expect(
      verify(
        'sha256',
        Buffer.from(`${head}.${body}`),
        { key, dsaEncoding: 'ieee-p1363' },
        Buffer.from(signature, 'base64url')
      )
    ).toBe(true);
    expect(seen).not.toContain(claims.jti);
    seen.push(claims.jti);
    return claims;
  };
  const fetch = async (url: string, init: { method: string; headers: Record<string, string>; body?: string }) => {
    if (url === `${PDS}/.well-known/oauth-protected-resource`) {
      return answer(200, { resource: PDS, authorization_servers: [ISSUER] });
    }
    if (url === `${ISSUER}/.well-known/oauth-authorization-server`) {
      return answer(200, {
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: `${ISSUER}/token`,
        pushed_authorization_request_endpoint: `${ISSUER}/par`,
        client_id_metadata_document_supported: true,
        dpop_signing_alg_values_supported: ['ES256'],
        code_challenge_methods_supported: ['S256'],
        scopes_supported: ['atproto'],
        ...meta
      });
    }
    const claims = proofOf(url, init.method, init.headers);
    if (url.startsWith(`${PDS}/xrpc/`)) {
      if (claims.nonce !== 'pds-nonce') {
        return answer(401, {}, { 'dpop-nonce': 'pds-nonce', 'www-authenticate': 'DPoP error="use_dpop_nonce"' });
      }
      const token = init.headers.authorization!.replace('DPoP ', '');
      expect(claims.ath).toBe(sha256url(token));
      return answer(200, { token });
    }
    if (claims.nonce !== 'as-nonce') return answer(400, { error: 'use_dpop_nonce' }, { 'dpop-nonce': 'as-nonce' });
    const form = new URLSearchParams(init.body);
    if (url === `${ISSUER}/par`) {
      challenge = form.get('code_challenge')!;
      return answer(201, { request_uri: 'urn:request:1' });
    }
    if (form.get('grant_type') === 'authorization_code' && sha256url(form.get('code_verifier')!) !== challenge) {
      return answer(400, { error: 'invalid_grant' });
    }
    if (form.get('grant_type') === 'refresh_token' && form.get('refresh_token') !== refreshToken) {
      return answer(400, { error: 'invalid_grant' });
    }
    tokens += 1;
    refreshToken = `refresh-${tokens}`;
    return answer(200, {
      access_token: `access-${tokens}`,
      refresh_token: refreshToken,
      token_type: 'DPoP',
      expires_in: 3600,
      scope,
      sub
    });
  };
  let now = 1_700_000_000_000;
  const client = new AtprotoOAuthClient({
    clientId: 'https://pod.example/api/move-in/client-metadata.json',
    redirectUri: 'https://pod.example/api/move-in/callback',
    scope: MOVE_IN_SCOPE,
    fetch,
    now: () => now
  });
  const start = () => client.start({ did: DID, pdsUrl: PDS, loginHint: 'alice.old.example', state: 'the-state' });
  const later = (ms: number) => {
    now += ms;
  };
  return { client, start, later };
}

describe('signing in at the old server', () => {
  test('goes to its own page, and the session is bound to a key and renewed in time', async () => {
    const { client, start, later } = signInServer();
    const { url, pending } = await start();
    expect(new URL(url).origin).toBe(ISSUER);
    expect(new URL(url).searchParams.get('request_uri')).toBe('urn:request:1');
    let session = await client.finish(pending, { code: 'a-code', iss: ISSUER });
    expect(session).toMatchObject({ did: DID, pdsUrl: PDS, accessToken: 'access-1' });
    const ask = async () =>
      JSON.parse(await (await client.request(session, '/xrpc/com.example.ask?a=1', { method: 'GET' })).text());
    expect(await ask()).toEqual({ token: 'access-1' });

    expect(await client.refreshed(session)).toBe(session);
    later(3_590_000);
    const old = session;
    session = await client.refreshed(session);
    expect(await ask()).toEqual({ token: 'access-2' });
    // The old refresh token is used up: whoever still has it has to sign in again.
    await expect(client.refreshed(old, { force: true })).rejects.toMatchObject({ code: 'expired' });
    await expect(client.request(session, 'https://elsewhere.example/xrpc/a', { method: 'GET' })).rejects.toMatchObject({
      code: 'refused'
    });
  });

  test('refuses another account, another server and one that offers no such sign-in', async () => {
    const other = signInServer({ sub: 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb' });
    const started = await other.start();
    await expect(other.client.finish(started.pending, { code: 'c', iss: ISSUER })).rejects.toThrow('Another account');
    await expect(
      other.client.finish(started.pending, { code: 'c', iss: 'https://evil.example' })
    ).rejects.toMatchObject({ code: 'refused' });
    for (const meta of [
      { issuer: 'https://evil.example' },
      { token_endpoint: 'http://old.example/token' },
      { client_id_metadata_document_supported: false }
    ]) {
      await expect(signInServer({ meta }).start()).rejects.toMatchObject({ code: 'unsupported' });
    }
  });

  test('knows a missing permission, and names as people paste them', () => {
    expect(mayChangeIdentity(MOVE_IN_SCOPE)).toBe(true);
    expect(mayChangeIdentity('atproto account:email identity:handle')).toBe(false);
    for (const pasted of [
      '\u202a@Alice.Example.com\u202c ',
      'https://bsky.app/profile/alice.example.com',
      'at://alice.example.com/'
    ]) {
      expect(tidyHandle(pasted)).toBe('alice.example.com');
    }
  });
});

const operation = (change: Partial<Operation> = {}) =>
  ({
    type: 'plc_operation',
    rotationKeys: ['did:key:mine', 'did:key:old-1', 'did:key:old-2'],
    verificationMethods: {
      atproto: 'did:key:old-commit',
      atproto_kem: 'did:key:old-kem',
      atproto_label: 'did:key:label'
    },
    alsoKnownAs: ['at://alice.old.example', 'https://alice.example'],
    services: {
      atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: PDS },
      atproto_labeler: { type: 'AtprotoLabeler', endpoint: 'https://labels.example' }
    },
    prev: null,
    sig: 'sig',
    ...change
  }) as unknown as Operation;
const ours = {
  rotationKeys: ['did:key:pod'],
  alsoKnownAs: ['at://alice.pod.example'],
  verificationMethods: { atproto: 'did:key:pod-commit' },
  services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://pod.example' } }
};
const OLD_KEYS = { rotationKeys: ['did:key:old-1', 'did:key:old-2'], verificationMethods: ['atproto', 'atproto_kem'] };

/** A whole move against two servers in memory. */
function move(change: Partial<State> = {}) {
  const state: State = {
    canonicalAccountId: 'https://pod.example/alice',
    did: DID,
    handle: 'alice.pod.example',
    oldHandle: 'alice.old.example',
    oldPdsUrl: PDS,
    phase: 'copying',
    problem: null,
    emailConfirmed: true,
    repo: null,
    preferences: null,
    blobs: null,
    codeRequestedAt: null,
    oldAccountOff: false,
    startedAt: '',
    updatedAt: '',
    finishedAt: null,
    ...change
  };
  const log: string[] = [];
  const old = {
    rev: 'rev-1',
    active: true,
    blobs: new Map<string, 'ok' | 'gone' | 'fails'>([
      ['cid-1', 'ok'],
      ['cid-2', 'ok']
    ]),
    keys: OLD_KEYS.rotationKeys,
    sign: (asked: object, prev: string): unknown => operation({ ...asked, prev } as Partial<Operation>)
  };
  const directory = { ops: [operation()] };
  const cidOf = (index: number) => `op-${index}`;
  const here = { blobs: new Set<string>(), named: [] as string[], live: false, refuse: false, down: false, busy: 0 };
  let kept: Operation | null = null;
  const identity = async () =>
    ({
      did: DID,
      operation: directory.ops[directory.ops.length - 1],
      cid: cidOf(directory.ops.length - 1),
      valid: directory.ops.map((item, index) => ({ operation: item, cid: cidOf(index) }))
    }) as never;
  const runner = () =>
    new MoveInRunner({
      state,
      wait: async () => undefined,
      record: {
        save: async () => undefined,
        saveOperation: async next => {
          kept = next;
        },
        loadOperation: async () => kept
      },
      oldServer: {
        latestRev: async () => old.rev,
        repo: async () => Readable.from([Buffer.from(old.rev)]),
        preferences: async () => [{ $type: 'app.bsky.actor.defs#labelersPref' }],
        blob: async cid => {
          const found = old.blobs.get(cid);
          if (found === 'fails') throw new Error('timeout');
          return found === 'ok' ? { body: Readable.from([cid]), mimeType: 'image/jpeg' } : null;
        },
        ownKeys: async () => ({ ...OLD_KEYS, rotationKeys: old.keys }),
        requestCode: async () => {
          log.push('code mailed');
        },
        signOperation: async (code, asked) => {
          if (code !== 'right') throw new MoveInError('code-wrong', 'wrong');
          return old.sign(asked, cidOf(directory.ops.length - 1));
        },
        isActive: async () => old.active,
        turnOff: async () => {
          log.push('old off');
          old.active = false;
        }
      },
      newServer: {
        importRepo: async (_did, car, signingKey) => {
          if (here.busy > 0) {
            here.busy -= 1;
            throw new MoveInError('failed-here', 'busy', { transient: true, againInMs: 10 });
          }
          let text = '';
          for await (const part of car) text += Buffer.from(part).toString();
          log.push(`import ${text} ${signingKey}`);
          here.named = [...old.blobs.keys()];
          return { records: here.named.length };
        },
        recordBlobs: async (_did, cursor) => {
          const cid = here.named.filter(item => item > (cursor ?? ''))[0];
          return cid ? { blobs: [{ cid, recordUris: [`at://${DID}/a/${cid}`] }], cursor: cid } : { blobs: [] };
        },
        linkBlobs: async (_did, blobs) => blobs.map(({ cid }) => cid).filter(cid => !here.blobs.has(cid)),
        putBlob: async (_did, cid) => {
          here.blobs.add(cid);
          return true;
        },
        putPreferences: async (_did, items) => items.length,
        identity,
        recommendedCredentials: async () => ours,
        submitOperation: async (_state, next) => {
          if (here.down) throw new MoveInError('failed-here', 'down', { transient: true });
          if (here.refuse) return false;
          log.push('identity moved');
          directory.ops.push(next);
          return true;
        },
        complete: async () => {
          const last = directory.ops[directory.ops.length - 1]!;
          here.live = last.services.atproto_pds?.endpoint === 'https://pod.example';
          return here.live;
        },
        mediaArrived: async () => {
          log.push('pictures arrived');
        }
      }
    });
  return { state, log, old, here, directory, runner };
}

describe('the move', () => {
  test('copies everything, waits for the code, brings what is new, goes live and turns the old account off', async () => {
    const { state, log, old, here, directory, runner } = move();
    await runner().run();
    expect(state).toMatchObject({ phase: 'needs-code', preferences: 1, repo: { rev: 'rev-1', records: 2 } });
    expect(state.blobs).toEqual({ total: 2, missing: {} });
    expect(log).toEqual(['import rev-1 did:key:old-commit']);
    expect(here.live).toBe(false);

    await runner().requestCode();
    await expect(runner().useCode('wrong')).rejects.toMatchObject({ problem: 'code-wrong' });
    expect(state.phase).toBe('needs-code');

    // Posted between the copy and the code.
    old.rev = 'rev-2';
    old.blobs.set('cid-3', 'ok');
    await runner().useCode('right');
    expect(directory.ops).toHaveLength(1);
    await runner().run();
    expect(log).toEqual([
      'import rev-1 did:key:old-commit',
      'code mailed',
      'import rev-2 did:key:old-commit',
      'identity moved',
      'old off'
    ]);
    expect([...here.blobs]).toEqual(['cid-1', 'cid-2', 'cid-3']);
    expect(state).toMatchObject({ phase: 'done', problem: null, oldAccountOff: true });
    expect(directory.ops[1]).toMatchObject({
      // The key the person added stays, ahead of ours. The old server's are gone.
      rotationKeys: ['did:key:mine', 'did:key:pod'],
      alsoKnownAs: ['at://alice.pod.example', 'https://alice.example'],
      verificationMethods: { atproto: 'did:key:pod-commit', atproto_label: 'did:key:label' },
      services: { atproto_labeler: { endpoint: 'https://labels.example' } }
    });
  });

  test('waits for its turn while others are taken in, and asks once more for pictures that failed', async () => {
    const { state, log, old, here, runner } = move();
    here.busy = 2;
    old.blobs.set('cid-2', 'fails');
    const link = here.blobs.add.bind(here.blobs);
    here.blobs.add = cid => {
      // The old server is back once the first pass is through the pictures it had.
      old.blobs.set('cid-2', 'ok');
      return link(cid);
    };
    await runner().run();
    expect(log).toEqual(['import rev-1 did:key:old-commit']);
    expect(state).toMatchObject({ phase: 'needs-code', problem: null, blobs: { missing: {} } });
    expect([...here.blobs]).toEqual(['cid-1', 'cid-2']);
  });

  test('is left for later when its turn does not come', async () => {
    const { state, here, runner } = move();
    here.busy = 1000;
    await runner().run();
    expect(state).toMatchObject({ phase: 'copying', problem: 'failed-here' });
    expect(here.busy).toBe(940);
  });

  test('keeps the old account on while a picture can still be fetched, not for one that is gone there too', async () => {
    const { state, log, old, runner } = move();
    old.blobs.set('cid-1', 'gone');
    old.blobs.set('cid-2', 'fails');
    await runner().run();
    expect(state).toMatchObject({ phase: 'needs-code', blobs: { missing: { 'cid-1': 'gone', 'cid-2': 'later' } } });
    await runner().useCode('right');
    await runner().run();
    expect(state).toMatchObject({ phase: 'done', oldAccountOff: false });
    expect(old.active).toBe(true);
    await runner().run();
    expect(log).not.toContain('pictures arrived');
    old.blobs.set('cid-2', 'ok');
    await runner().run();
    expect(log.slice(-2)).toEqual(['pictures arrived', 'old off']);
    expect(state).toMatchObject({ oldAccountOff: true, blobs: { missing: { 'cid-1': 'gone' } } });
  });

  test('goes on after an interruption without asking for another code, and sends the change once', async () => {
    const { state, here, directory, runner } = move();
    await runner().run();
    await runner().useCode('right');
    here.down = true;
    await runner().run();
    expect(state).toMatchObject({ phase: 'finishing', problem: 'failed-here' });
    here.down = false;
    await runner().run();
    expect(state).toMatchObject({ phase: 'done', problem: null });
    // As if the process had stopped right after the directory took it.
    state.phase = 'finishing';
    await runner().run();
    expect(state.phase).toBe('done');
    expect(directory.ops).toHaveLength(2);
  });

  test('asks for a new code when the identity changed meanwhile or the directory refuses', async () => {
    const changed = move();
    await changed.runner().run();
    await changed.runner().useCode('right');
    changed.directory.ops.push(operation({ prev: 'op-0' }));
    await changed.runner().run();
    expect(changed.state).toMatchObject({ phase: 'needs-code', problem: 'identity-changed' });
    expect(changed.here.live).toBe(false);

    const refused = move();
    await refused.runner().run();
    await refused.runner().useCode('right');
    refused.here.refuse = true;
    await refused.runner().run();
    expect(refused.state).toMatchObject({ phase: 'needs-code', problem: 'identity-changed' });
    expect(refused.old.active).toBe(true);
  });

  test('sends nothing the old server signed differently, and loses no key it can not tell apart', async () => {
    const asked = credentialsForMove(operation(), ours, OLD_KEYS);
    expect(checkSignedOperation(operation({ ...asked, prev: 'op-0' } as never), asked, 'op-0')).toBeTruthy();
    for (const change of [
      { rotationKeys: ['did:key:old-1', ...asked.rotationKeys] },
      { prev: 'op-9' },
      { alsoKnownAs: ['at://eve.example'] }
    ]) {
      const signed = operation({ ...asked, prev: 'op-0', ...change } as never);
      expect(() => checkSignedOperation(signed, asked, 'op-0')).toThrow(MoveInError);
    }
    const { state, old, runner } = move();
    await runner().run();
    old.keys = [];
    await expect(runner().useCode('right')).rejects.toMatchObject({ problem: 'old-server-refused' });
    expect(state.phase).toBe('needs-code');
  });

  test('can be called off until the code is used, not after', async () => {
    const { state, runner } = move();
    await runner().run();
    await runner().stop();
    expect(state.phase).toBe('stopped');
    state.phase = 'finishing';
    await expect(runner().stop()).rejects.toThrow(MoveInError);
  });
});
