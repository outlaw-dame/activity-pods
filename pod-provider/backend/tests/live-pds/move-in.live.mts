/**
 * An account moves in from Bluesky's own server software (@atproto/pds, as bsky.social runs it): the person signs in on
 * its page, and its posts, pictures and identity come over. Run by .github/workflows/move-in-live.yml:
 *
 *   npm ci --prefix pod-provider/backend/tests/live-pds
 *   node --test pod-provider/backend/tests/live-pds/move-in.live.mts
 *
 * The old server and the identity directory run in this process, with nothing outside it. The directory checks every
 * change with Bluesky's own rules (@did-plc/lib). What the Pod does with a repository is tested elsewhere
 * (tests/atproto-repo-import.test.ts).
 */
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { Secp256k1Keypair } from '@atproto/crypto';
import { cidForLex, decode } from '@atproto/lex-cbor';
import { readCarWithRoot, verifyCommitSig } from '@atproto/repo';
import * as plc from '@did-plc/lib';
import { AtprotoOAuthClient } from '../../lib/atproto-oauth-client.mts';
import type { OAuthRequestInit, OAuthSession } from '../../lib/atproto-oauth-client.mts';
import { MoveInRunner } from '../../lib/atproto-move-in-runner.mts';
import type { MoveInState, PlcCredentials } from '../../lib/atproto-move-in-runner.mts';
import { validatePlcAuditLog } from '../../lib/atproto-plc-log.mts';
import type { PlcSignedOperation } from '../../lib/atproto-signing-policy.mts';
import { MOVE_IN_SCOPE, mayChangeIdentity } from '../../lib/atproto-move-in.mts';

const OLD = 'https://pds.old.test';
const HERE = 'https://pod.new.test';
const PASSWORD = 'not-a-real-password';
const CALLBACK = 'http://127.0.0.1/callback';

/** The parts of Bluesky's server this test reaches into. */
interface OldPds {
  ctx: {
    mailer: { sendPlcOperation: (params: { token: string }) => Promise<void> };
    plcClient: plc.Client;
    plcRotationKey: Secp256k1Keypair;
  };
  server: http.Server;
  start: () => Promise<unknown>;
  destroy: () => Promise<void>;
}
/** The fields of the old server's answers that this test reads. */
interface Answer {
  did: string;
  accessJwt: string;
  blob: { ref: { $link: string } };
  rev: string;
  active: boolean;
  emailConfirmed: boolean;
  rotationKeys: string[];
  verificationMethods: Record<string, string>;
  operation: unknown;
  ephemeralToken: string;
  url: string;
}
const answerOf = async (response: Response) => (await response.json()) as Answer;

/** A directory of identities in memory, as strict as the real one. */
function directory() {
  const logs = new Map<string, plc.IndexedOperation[]>();
  const server = http.createServer(async (request, response) => {
    const send = (status: number, body: unknown) => {
      response.writeHead(status, { 'content-type': 'application/json' });
      response.end(JSON.stringify(body));
    };
    try {
      const [, did = '', ...view] = decodeURIComponent(request.url ?? '').split('/');
      const log = logs.get(did) ?? [];
      if (request.method === 'POST') {
        const chunks: Buffer[] = [];
        for await (const chunk of request) chunks.push(chunk as Buffer);
        const operation = JSON.parse(Buffer.concat(chunks).toString());
        const now = new Date();
        await plc.assureValidNextOp(did, log, operation, now);
        const cid = (await cidForLex(operation)) as plc.IndexedOperation['cid'];
        logs.set(did, [...log, { did, operation, cid, nullified: false, createdAt: now }]);
        return send(200, {});
      }
      const last = log.at(-1);
      if (!last) return send(404, { message: 'DID not registered' });
      const what = view.join('/');
      if (what === 'log/audit')
        return send(
          200,
          log.map(entry => ({ ...entry, cid: entry.cid.toString() }))
        );
      if (what === 'log/last') return send(200, last.operation);
      const data = plc.opToData(did, last.operation)!;
      return send(200, what === 'data' ? data : await plc.formatDidDoc(data));
    } catch (error) {
      return send(400, { message: (error as Error).message });
    }
  });
  return { server, logs };
}

const listen = (server: http.Server) =>
  new Promise<string>(resolve => {
    server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`));
  });

let plcServer: ReturnType<typeof directory>;
let plcUrl = '';
let pds: OldPds;
let pdsUrl = '';
let dataDir = '';
let mailed = '';

before(async () => {
  plcServer = directory();
  plcUrl = await listen(plcServer.server);
  dataDir = await mkdtemp(path.join(tmpdir(), 'move-in-'));
  const { PDS, envToCfg, envToSecrets } = await import('@atproto/pds' as string);
  const hex = () => randomBytes(32).toString('hex');
  const env = {
    hostname: 'pds.old.test',
    port: 0,
    devMode: true,
    disableSsrfProtection: true,
    inviteRequired: false,
    dataDirectory: dataDir,
    blobstoreDiskLocation: path.join(dataDir, 'blobs'),
    didPlcUrl: plcUrl,
    serviceHandleDomains: ['.old.test'],
    recoveryDidKey: (await Secp256k1Keypair.create()).did(),
    crawlers: [],
    jwtSecret: hex(),
    dpopSecret: hex(),
    adminPassword: hex(),
    plcRotationKeyK256PrivateKeyHex: hex()
  };
  pds = await PDS.create(envToCfg(env), envToSecrets(env));
  // The code comes by mail; here, straight from the mailer.
  pds.ctx.mailer.sendPlcOperation = async ({ token }: { token: string }) => {
    mailed = token;
  };
  await pds.start();
  pdsUrl = `http://127.0.0.1:${(pds.server.address() as AddressInfo).port}`;
});

after(async () => {
  await pds?.destroy();
  plcServer.server.close();
  await rm(dataDir, { recursive: true, force: true });
});

/** To the old server under its own name; the network between is this process. */
const toOld = (url: string, init: RequestInit = {}) => {
  assert.equal(new URL(url).origin, OLD);
  return fetch(pdsUrl + url.slice(OLD.length), { redirect: 'manual', ...init });
};

/** What the person does in their browser: sign in on the old server's page, and approve. */
async function approve(authorizeUrl: string, did: string): Promise<URL> {
  const jar = new Map<string, string>();
  // By hand: fetch sets the headers itself that tell the page's own requests from others.
  const browse = async (url: string, headers: Record<string, string>, json?: object) => {
    const { origin, pathname, search } = new URL(url);
    assert.equal(origin, OLD);
    const request = http.request(pdsUrl + pathname + search, {
      method: json ? 'POST' : 'GET',
      headers: {
        'user-agent': 'a browser',
        'accept-language': 'en',
        ...headers,
        ...(json ? { 'content-type': 'application/json' } : {}),
        cookie: [...jar].map(([name, value]) => `${name}=${value}`).join('; ')
      }
    });
    request.end(json ? JSON.stringify(json) : undefined);
    const [response] = (await once(request, 'response')) as [http.IncomingMessage];
    for (const cookie of response.headers['set-cookie'] ?? []) {
      const [name, ...value] = cookie.split(';')[0]!.split('=');
      jar.set(name!, value.join('='));
    }
    let text = '';
    for await (const chunk of response) text += String(chunk);
    return { status: response.statusCode, location: response.headers.location, text };
  };
  const page = { 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document', 'sec-fetch-site': 'cross-site' };
  const shown = await browse(authorizeUrl, page);
  assert.equal(shown.status, 200, shown.text);
  const act = async (endpoint: string, json: object, bearer?: string) => {
    const response = await browse(
      `${OLD}/@atproto/oauth-provider/~api${endpoint}`,
      {
        'sec-fetch-mode': 'same-origin',
        'sec-fetch-dest': 'empty',
        'sec-fetch-site': 'same-origin',
        origin: OLD,
        referer: authorizeUrl,
        'x-csrf-token': jar.get('csrf-token') ?? '',
        ...(bearer ? { authorization: `Bearer ${bearer}` } : {})
      },
      json
    );
    assert.equal(response.status, 200, response.text);
    return JSON.parse(response.text) as Answer;
  };
  const { ephemeralToken } = await act('/sign-in', {
    locale: 'en',
    identifier: 'alice.old.test',
    password: PASSWORD,
    remember: false
  });
  const { url } = await act('/consent', { did, scope: MOVE_IN_SCOPE }, ephemeralToken);
  const back = await browse(url, { ...page, 'sec-fetch-site': 'same-origin', referer: authorizeUrl });
  assert.ok(back.location, back.text);
  return new URL(back.location);
}

test('an account on Bluesky’s own server moves in', async () => {
  const xrpc = async (nsid: string, token: string, body: string | Uint8Array, type = 'application/json') => {
    const response = await toOld(`${OLD}/xrpc/${nsid}`, {
      method: 'POST',
      headers: { 'content-type': type, ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body
    });
    const answer = await answerOf(response);
    assert.equal(response.status, 200, JSON.stringify(answer));
    return answer;
  };
  const account = await xrpc(
    'com.atproto.server.createAccount',
    '',
    JSON.stringify({ handle: 'alice.old.test', email: 'alice@old.test', password: PASSWORD })
  );
  const { did } = account;
  const picture = Buffer.from('a picture, as far as this test cares');
  const { blob } = await xrpc('com.atproto.repo.uploadBlob', account.accessJwt, picture, 'image/png');
  const post = (text: string, extra: object = {}) =>
    xrpc(
      'com.atproto.repo.createRecord',
      account.accessJwt,
      JSON.stringify({
        repo: did,
        collection: 'app.bsky.feed.post',
        record: { $type: 'app.bsky.feed.post', text, createdAt: new Date().toISOString(), ...extra }
      })
    );
  await post('hello', { embed: { $type: 'app.bsky.embed.images', images: [{ image: blob, alt: 'a picture' }] } });

  // A key of the person's own, as goat adds one.
  const mine = await Secp256k1Keypair.create();
  const first = plcServer.logs.get(did)!.at(-1)!;
  await pds.ctx.plcClient.updateRotationKeys(did, pds.ctx.plcRotationKey, [
    mine.did(),
    ...(first.operation as plc.Operation).rotationKeys
  ]);

  // Signing in, on the old server's own page. A client on this machine needs no document of its own.
  const clientId = `http://localhost?${new URLSearchParams({ redirect_uri: CALLBACK, scope: MOVE_IN_SCOPE })}`;
  const client = new AtprotoOAuthClient<Response>({
    clientId,
    redirectUri: CALLBACK,
    scope: MOVE_IN_SCOPE,
    fetch: (url: string, init: OAuthRequestInit) => toOld(url, init)
  });
  const { url, pending } = await client.start({ did, pdsUrl: OLD, loginHint: 'alice.old.test', state: 'the-state' });
  const callback = await approve(url, did);
  assert.equal(callback.searchParams.get('state'), 'the-state');
  let session: OAuthSession = await client.finish(pending, {
    code: callback.searchParams.get('code')!,
    iss: callback.searchParams.get('iss')
  });
  assert.equal(session.did, did);
  assert.ok(mayChangeIdentity(session.scope), session.scope);
  session = await client.refreshed(session, { force: true });

  const ask = async (nsid: string, init: { method: string; json?: unknown } = { method: 'GET' }) => {
    const response = await client.request(session, `/xrpc/${nsid}`, init);
    const text = await response.text();
    assert.ok(response.ok, `${nsid}: ${response.status} ${text}`);
    return (text ? JSON.parse(text) : {}) as Answer;
  };
  assert.equal((await ask('com.atproto.server.getSession')).emailConfirmed, false);

  const commitKey = await Secp256k1Keypair.create();
  const rotationKey = await Secp256k1Keypair.create();
  const ours: PlcCredentials = {
    rotationKeys: [rotationKey.did()],
    alsoKnownAs: ['at://alice.new.test'],
    verificationMethods: { atproto: commitKey.did() },
    services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: HERE } }
  };
  const identity = async () =>
    validatePlcAuditLog(did, (await (await fetch(`${plcUrl}/${did}/log/audit`)).json()) as never);
  const pictures = new Map<string, Buffer>();
  let signed: PlcSignedOperation | null = null;
  let live = false;
  const query = async (nsid: string, params: Record<string, string>) => {
    const response = await toOld(`${OLD}/xrpc/${nsid}?${new URLSearchParams(params)}`);
    assert.ok(response.ok, `${nsid}: ${response.status}`);
    return response;
  };
  const now = new Date().toISOString();
  const state: MoveInState = {
    canonicalAccountId: `${HERE}/alice`,
    did,
    handle: 'alice.new.test',
    oldHandle: 'alice.old.test',
    oldPdsUrl: OLD,
    phase: 'copying',
    problem: null,
    emailConfirmed: null,
    repo: null,
    preferences: 0,
    blobs: null,
    codeRequestedAt: null,
    oldAccountOff: false,
    startedAt: now,
    updatedAt: now,
    finishedAt: null
  };
  const runner = new MoveInRunner({
    state,
    oldServer: {
      latestRev: async () => (await answerOf(await query('com.atproto.sync.getLatestCommit', { did }))).rev,
      repo: async () => (await query('com.atproto.sync.getRepo', { did })).body as unknown as AsyncIterable<Uint8Array>,
      preferences: async () => [],
      blob: async cid => {
        const response = await query('com.atproto.sync.getBlob', { did, cid });
        return { body: response.body as never, mimeType: response.headers.get('content-type')! };
      },
      ownKeys: async () => {
        const { rotationKeys, verificationMethods } = await ask('com.atproto.identity.getRecommendedDidCredentials');
        return { rotationKeys, verificationMethods: Object.keys(verificationMethods) };
      },
      requestCode: async () => {
        await ask('com.atproto.identity.requestPlcOperationSignature', { method: 'POST' });
      },
      signOperation: async (code, credentials) =>
        (
          await ask('com.atproto.identity.signPlcOperation', {
            method: 'POST',
            json: { token: code, ...credentials }
          })
        ).operation,
      isActive: async () => (await answerOf(await query('com.atproto.sync.getRepoStatus', { did }))).active,
      turnOff: async () => {
        await ask('com.atproto.server.deactivateAccount', { method: 'POST', json: {} });
      }
    },
    newServer: {
      importRepo: async (_did, car, signingKey) => {
        const chunks: Uint8Array[] = [];
        for await (const chunk of car) chunks.push(chunk);
        const { root, blocks } = await readCarWithRoot(Buffer.concat(chunks));
        const commit = decode(blocks.get(root as never)!) as never;
        assert.ok(await verifyCommitSig(commit, signingKey!), 'the commit is signed by the key of the identity');
        return { records: blocks.size };
      },
      recordBlobs: async () => ({ blobs: [{ cid: blob.ref.$link, recordUris: [`at://${did}/app.bsky.feed.post/1`] }] }),
      linkBlobs: async (_did, blobs) => blobs.map(({ cid }) => cid).filter(cid => !pictures.has(cid)),
      putBlob: async (_did, cid, { body, mimeType }) => {
        assert.equal(mimeType, 'image/png');
        const chunks: Uint8Array[] = [];
        for await (const chunk of body as unknown as AsyncIterable<Uint8Array>) chunks.push(chunk);
        pictures.set(cid, Buffer.concat(chunks));
        return true;
      },
      putPreferences: async () => 0,
      identity,
      recommendedCredentials: async () => ours,
      submitOperation: async (_state, operation) => {
        const response = await fetch(`${plcUrl}/${did}`, { method: 'POST', body: JSON.stringify(operation) });
        assert.ok(response.ok, await response.text());
        return true;
      },
      complete: async () => {
        live = (await identity()).operation.services.atproto_pds?.endpoint === HERE;
        return live;
      },
      mediaArrived: async () => undefined
    },
    record: {
      save: async () => undefined,
      saveOperation: async operation => {
        signed = operation;
      },
      loadOperation: async () => signed
    }
  });

  await runner.run();
  assert.deepEqual({ phase: state.phase, problem: state.problem }, { phase: 'needs-code', problem: null });
  assert.deepEqual(pictures.get(blob.ref.$link), picture);
  const copied = state.repo!.rev;

  await post('written while the code was on its way');
  await runner.requestCode();
  assert.match(mailed, /\S{4,}/);
  await runner.useCode(mailed);
  await runner.run();

  assert.deepEqual({ phase: state.phase, problem: state.problem }, { phase: 'done', problem: null });
  assert.ok(live);
  assert.notEqual(state.repo!.rev, copied, 'the newest post came along');
  const { operation } = await identity();
  assert.deepEqual(operation.rotationKeys, [mine.did(), rotationKey.did()]);
  assert.deepEqual(operation.verificationMethods, { atproto: commitKey.did() });
  assert.deepEqual(operation.alsoKnownAs, ['at://alice.new.test']);
  assert.equal(operation.services.atproto_pds!.endpoint, HERE);
  assert.equal(state.oldAccountOff, true);
  const { active } = await answerOf(await query('com.atproto.sync.getRepoStatus', { did }));
  assert.equal(active, false, 'the old account is turned off, not deleted');
});
