'use strict';

import type { AddressInfo } from 'net';
import type { Server } from 'http';

const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');
const { generateKeyPairSync, createSign }: typeof import('crypto') = require('crypto');
const patch = require('../scripts/patch-semapps-activitypub-remote-federation.ts');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const { pristine, patchedChain, loadPatchedModule } = require('./support/apdm-semapps-1.3.6');

const backend = path.resolve(__dirname, '..');

// Moleculer call params, as the patched SemApps code sends them.
type CallParams = Record<string, any>;
// A request the test servers below received.
interface SeenRequest {
  url?: string;
  signature: string | string[] | null;
  accept?: string;
}

describe('SemApps remote federation patch', () => {
  test('patches the pristine actor, the chained outbox and the signature service into valid modules', () => {
    const chain = patchedChain({ until: 'inbound' });
    for (const [patcher, source] of [
      [patch.patchActor, pristine('actor')],
      [patch.patchOutbox, chain.outbox],
      [patch.patchSignature, pristine('httpSignatures')],
      [patch.patchKeys, pristine('keys')],
      [patch.patchRemoteGetNetwork, pristine('remoteGetNetwork')]
    ]) {
      const result = patcher(source);
      expect(result.changed).toBe(true);
      expect(result.source).toContain(patch.MARKER);
      expect(() => assertModuleSyntax(result.source)).not.toThrow();
      // Running it again verifies instead of patching twice.
      expect(patcher(result.source)).toEqual({ source: result.source, changed: false });
    }
  });

  test('fetches remote actors as ActivityPub documents, signed only for an account of this provider, on another origin', () => {
    const { source } = patch.patchActor(pristine('actor'));
    expect(source).not.toContain("headers: { Accept: 'application/json' }");
    expect(source).toContain(JSON.stringify(patch.ACCEPT));
    expect(source).toContain('new URL(webId).origin !== new URL(actorUri).origin');
    expect(source).toContain("const account = await ctx.call('auth.account.findByWebId', { webId });");
    expect(source).toContain('if (account && account.webId === webId)');
    expect(source).not.toContain("ctx.call('ldp.remote.isRemote', { resourceUri: webId })");
    expect(source).toContain(
      "ctx.call('signature.generateSignatureHeaders', { url: actorUri, method: 'GET', actorUri: signer })"
    );
    // A page that isn't JSON (an HTML profile) reads as no actor rather than throwing.
    expect(source).toMatch(/try \{\s+return await response\.json\(\);\s+\}\s+catch \{\s+return false;/u);
  });

  test('native remote delivery resolves the inbox as the sender and posts activity+json', () => {
    const { source } = patch.patchOutbox(patchedChain({ until: 'inbound' }).outbox);
    const remotePost = source.slice(source.indexOf('remotePost: {'));
    expect(remotePost).toContain("webId: typeof activity.actor === 'string' ? activity.actor : 'system'");
    expect(remotePost).toContain("'Content-Type': 'application/activity+json'");
    expect(remotePost).not.toContain("'Content-Type': 'application/json',");
    // Local delivery still resolves inboxes as 'system'.
    expect(source.slice(0, source.indexOf('remotePost: {'))).toContain(
      "predicate: 'inbox',\n                webId: 'system'"
    );
  });

  test('verifying a signed request fetches the signer as an ActivityPub document and survives an HTML page', () => {
    const { source } = patch.patchKeys(pristine('keys'));
    const handler = source.slice(source.indexOf('getRemotePublicKeys: {'));
    expect(handler).not.toContain("Accept: 'application/json'");
    // Both the signer's document and a key it names go through fetchSignerDocument, which asks for
    // ActivityPub JSON.
    expect(handler.split('await fetchSignerDocument(ctx, ').length - 1).toBe(2);
    expect(source.slice(source.indexOf('async function fetchSignerDocument'))).toContain(
      `Accept: ${JSON.stringify(patch.ACCEPT)}`
    );
    expect(handler).toMatch(/try \{\s+actor = await response\.json\(\);\s+\}\s+catch \{\s+return false;/u);
    expect(handler).toMatch(/try \{\s+dereferencedKey = await response\.json\(\);\s+\}\s+catch \{\s+return false;/u);
    // Misskey types its key "Key": a PEM key is kept for the verifier, which checks it is RSA.
    expect(handler).toContain("types.includes(KEY_TYPES.RSA) || typeof key.publicKeyPem === 'string'");
  });

  test('signs with <actor>#main-key, the key id Pods present', async () => {
    const { source } = patch.patchSignature(pristine('httpSignatures'));
    const start = source.indexOf('keyId: (() => {') + 'keyId: '.length;
    const end = source.indexOf('})(),', start) + '})()'.length;
    // eslint-disable-next-line no-new-func
    const keyIdFor = new Function('actorUri', `return ${source.slice(start, end)};`);
    expect(keyIdFor('https://pods.example/alice')).toBe('https://pods.example/alice#main-key');
    expect(keyIdFor('https://pods.example/alice#me')).toBe('https://pods.example/alice#me');
    expect(keyIdFor('https://user:pw@pods.example/alice')).toBe('https://user:pw@pods.example/alice');
    expect(keyIdFor('not a url')).toBe('not a url');
  });

  test('refuses a drifted SemApps source and a marker without the full patch', () => {
    expect(() => patch.patchActor('export default {};')).toThrow(/expected exactly 1 occurrence/u);
    expect(() => patch.patchSignature(`// ${patch.MARKER}\n`)).toThrow(/without the complete patch/u);
  });

  test('runs in the postinstall chain after the other SemApps patches and ships in the image', () => {
    const { scripts } = JSON.parse(fs.readFileSync(path.join(backend, 'package.json'), 'utf8'));
    const chain = scripts.postinstall.split('&&').map((command: string) => command.trim());
    const own = chain.indexOf('node scripts/patch-semapps-activitypub-remote-federation.ts');
    expect(own).toBeGreaterThan(chain.indexOf('node scripts/patch-semapps-activitypub-inbound-combined-write.ts'));
    const dockerfile = fs.readFileSync(path.resolve(backend, '../docker/backend.dockerfile'), 'utf8');
    expect(dockerfile).toContain('backend/scripts/patch-semapps-activitypub-remote-federation.ts');
  });
});

describe('patched SemApps HTTP signature verification', () => {
  const rsa = () =>
    generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
  const signer = rsa();
  const stranger = rsa();
  // The patched SemApps signature service schema, loaded at run time.
  let service: ReturnType<typeof loadPatchedModule>;
  let fetched: string[];

  beforeAll(() => {
    service = loadPatchedModule('httpSignatures', patchedChain().httpSignatures);
  });

  function signedHeaders({
    keyId,
    algorithm,
    privateKey = signer.privateKey
  }: {
    keyId: string;
    algorithm: string;
    privateKey?: string;
  }) {
    const date = new Date().toUTCString();
    const sign = createSign('sha256');
    sign.update(`(request-target): get /alice\nhost: pods.example\ndate: ${date}`);
    const signature = sign.sign(privateKey).toString('base64');
    return {
      host: 'pods.example',
      date,
      signature: `keyId="${keyId}",algorithm="${algorithm}",headers="(request-target) host date",signature="${signature}"`
    };
  }

  // keys: what the keyId's document lists; actors: the actor documents a claimed controller fetch returns.
  // The request is addressed to the Pod "alice", so a controller is fetched signed as her.
  function verify(headers: Record<string, string>, keys: unknown, actors: Record<string, unknown> = {}) {
    fetched = [];
    return service.actions.verifyHttpSignature.handler.call(service, {
      params: { url: 'https://pods.example/alice', path: '/alice', method: 'GET', headers },
      call: async (action: string, params: CallParams, opts: { meta: unknown }) => {
        if (action === 'keys.getRemotePublicKeys') {
          fetched.push(params.webId);
          return keys;
        }
        if (action === 'auth.account.findByUsername') {
          return params.username === 'alice' ? { webId: 'https://pods.example/alice' } : null;
        }
        expect(action).toBe('activitypub.actor.get');
        expect(params.webId).toBe('https://pods.example/alice');
        expect(opts.meta).toMatchObject({ dataset: undefined, webId: 'https://pods.example/alice' });
        fetched.push(params.actorUri);
        return actors[params.actorUri] ?? false;
      }
    });
  }

  const GTS = 'https://gts.example/users/bob';
  const MASTODON = 'https://mastodon.example/users/carol';
  const SEMAPPS = 'https://semapps.example/dave';

  test('accepts hs2019 from an RSA key and names the key controller as the signer (GoToSocial)', async () => {
    const key = { id: `${GTS}/main-key`, owner: GTS, publicKeyPem: signer.publicKey };
    const result = await verify(signedHeaders({ keyId: `${GTS}/main-key`, algorithm: 'hs2019' }), [key], {
      [GTS]: { id: GTS, type: 'Person', publicKey: key }
    });
    expect(result).toMatchObject({ isValid: true, actorUri: GTS });
    expect(fetched).toEqual([`${GTS}/main-key`, GTS]);
  });

  test('refuses a key document that names a same-origin controller whose own document does not list it', async () => {
    const VICTIM = 'https://gts.example/users/victim';
    const ATTACKER_KEY = 'https://gts.example/users/attacker';
    const forged = { id: ATTACKER_KEY, owner: VICTIM, publicKeyPem: signer.publicKey };
    const headers = signedHeaders({ keyId: ATTACKER_KEY, algorithm: 'rsa-sha256' });
    const victimActor = (publicKey: unknown) => ({ id: VICTIM, type: 'Person', publicKey });
    expect(
      (
        await verify(headers, [forged], {
          [VICTIM]: victimActor({ id: `${VICTIM}/main-key`, owner: VICTIM, publicKeyPem: stranger.publicKey })
        })
      ).isValid
    ).toBe(false);
    expect((await verify(headers, [forged], {})).isValid).toBe(false);
    // Listing the same id with another PEM is not enough either.
    expect(
      (await verify(headers, [forged], { [VICTIM]: victimActor({ ...forged, publicKeyPem: stranger.publicKey }) }))
        .isValid
    ).toBe(false);
    expect(fetched).toEqual([ATTACKER_KEY, VICTIM]);
  });

  test('accepts a fragment keyId only for that exact key, controlled by the document it is in (Mastodon, Pods)', async () => {
    const headers = signedHeaders({ keyId: `${MASTODON}#main-key`, algorithm: 'rsa-sha256' });
    expect(
      await verify(headers, [{ id: `${MASTODON}#main-key`, owner: MASTODON, publicKeyPem: signer.publicKey }])
    ).toMatchObject({
      isValid: true,
      actorUri: MASTODON
    });
    expect(fetched).toEqual([MASTODON]);
    expect(
      (await verify(headers, [{ id: `${MASTODON}#other`, owner: MASTODON, publicKeyPem: signer.publicKey }])).isValid
    ).toBe(false);
    expect(
      (
        await verify(headers, [
          { id: `${MASTODON}#main-key`, owner: 'https://elsewhere.example/x', publicKeyPem: signer.publicKey }
        ])
      ).isValid
    ).toBe(false);
  });

  test('accepts a keyId that names the actor, as SemApps peers sign', async () => {
    const result = await verify(signedHeaders({ keyId: SEMAPPS, algorithm: 'rsa-sha256' }), [
      { id: `${SEMAPPS}/key/1`, owner: SEMAPPS, publicKeyPem: signer.publicKey }
    ]);
    expect(result).toMatchObject({ isValid: true, actorUri: SEMAPPS });
    expect(fetched).toEqual([SEMAPPS]);
  });

  test('refuses a signature from another key', async () => {
    const result = await verify(
      signedHeaders({ keyId: `${GTS}/main-key`, algorithm: 'hs2019', privateKey: stranger.privateKey }),
      [{ id: `${GTS}/main-key`, owner: GTS, publicKeyPem: signer.publicKey }]
    );
    expect(result.isValid).toBe(false);
  });

  test('a signer whose server refuses the unsigned fetch is fetched again signed as the Pod addressed', async () => {
    const key = { id: `${MASTODON}#main-key`, owner: MASTODON, publicKeyPem: signer.publicKey };
    const asked: (string | null)[] = [];
    const result = await service.actions.verifyHttpSignature.handler.call(service, {
      params: {
        url: 'https://pods.example/alice',
        path: '/alice',
        method: 'GET',
        headers: signedHeaders({ keyId: `${MASTODON}#main-key`, algorithm: 'rsa-sha256' })
      },
      call: async (action: string, params: CallParams) => {
        if (action === 'auth.account.findByUsername') {
          return params.username === 'alice' ? { webId: 'https://pods.example/alice' } : null;
        }
        expect(action).toBe('keys.getRemotePublicKeys');
        asked.push(params.signAs ?? null);
        // Authorized fetch: the unsigned fetch is refused.
        return params.signAs === 'https://pods.example/alice' ? [key] : false;
      }
    });
    expect(result).toMatchObject({ isValid: true, actorUri: MASTODON });
    expect(asked).toEqual([null, 'https://pods.example/alice']);
  });

  test('a signer served unsigned is not fetched again, and a caller can name the Pod or none', async () => {
    const key = { id: `${MASTODON}#main-key`, owner: MASTODON, publicKeyPem: signer.publicKey };
    const headers = signedHeaders({ keyId: `${MASTODON}#main-key`, algorithm: 'rsa-sha256' });
    const run = async (extra: Record<string, unknown>, keysFor: (signAs: string | undefined) => unknown) => {
      const actions: [string, unknown][] = [];
      const result = await service.actions.verifyHttpSignature.handler.call(service, {
        params: { url: 'https://pods.example/alice', method: 'GET', headers, ...extra },
        call: async (action: string, params: CallParams) => {
          actions.push([action, params.signAs ?? params.username ?? null]);
          if (action === 'keys.getRemotePublicKeys') return keysFor(params.signAs);
          throw new Error(`unexpected ${action}`);
        }
      });
      return { result, actions };
    };
    // Served unsigned: one fetch, no account lookup.
    let { result, actions } = await run({ signAs: 'https://pods.example/bob' }, () => [key]);
    expect(result.isValid).toBe(true);
    expect(actions).toEqual([['keys.getRemotePublicKeys', null]]);
    // Refused unsigned: the named Pod signs, with no lookup by path.
    ({ result, actions } = await run({ signAs: 'https://pods.example/bob' }, signAs => (signAs ? [key] : false)));
    expect(result.isValid).toBe(true);
    expect(actions).toEqual([
      ['keys.getRemotePublicKeys', null],
      ['keys.getRemotePublicKeys', 'https://pods.example/bob']
    ]);
    // No Pod to sign as: refused, and the caller hears no key could be had.
    ({ result, actions } = await run({ signAs: null }, () => false));
    expect(result).toEqual({ isValid: false, keysUnavailable: true });
    expect(actions).toEqual([['keys.getRemotePublicKeys', null]]);
  });

  test('signs with <actor>#main-key', async () => {
    const headers = await service.actions.generateSignatureHeaders.handler.call(
      { ...service, ...service.methods },
      {
        params: {
          url: 'https://remote.example/inbox',
          method: 'POST',
          body: '{}',
          actorUri: 'https://pods.example/alice'
        },
        call: async () => [{ privateKeyPem: signer.privateKey }]
      }
    );
    expect(headers.Signature).toContain('keyId="https://pods.example/alice#main-key"');
  });
});

describe('patched SemApps signer key fetch', () => {
  // The keys module itself imports ESM-only packages Jest does not transform, so the helper the patch
  // adds is taken from the patched source and run on its own.
  const http: typeof import('http') = require('http');
  // The helper the patch adds to the keys service, taken from the patched source.
  let fetchSignerDocument: (ctx: unknown, url: string, signAs: string | undefined) => Promise<Response>;
  let server: Server;
  let origin: string;
  let seen: SeenRequest[];

  beforeAll(async () => {
    const source = patchedChain().keys;
    const start = source.indexOf('const signedSignerFetchesInFlight');
    const end = source.indexOf('const KeysService = {');
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    // eslint-disable-next-line no-new-func
    fetchSignerDocument = new Function(`${source.slice(start, end)}\nreturn fetchSignerDocument;`)();
    // A server with authorized fetch: its actor is served only to a signed request.
    server = http.createServer((req, res) => {
      seen.push({ url: req.url, signature: req.headers.signature || null, accept: req.headers.accept });
      const ok = Boolean(req.headers.signature) && !req.url!.startsWith('/refuse');
      res.writeHead(ok ? 200 : 401, { 'content-type': 'application/activity+json' });
      res.end(ok ? JSON.stringify({ id: `${origin}${req.url}` }) : '{"error":"Request not signed"}');
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  // server.close passes its error, if any, on to resolve.
  afterAll(() => new Promise<Error | void>(resolve => (server ? server.close(resolve) : resolve())));

  async function get(url: string, signAs: string | undefined, accounts = ['https://pods.example/alice']) {
    seen = [];
    const calls: string[] = [];
    const ctx = {
      call: async (action: string, params: CallParams) => {
        calls.push(action);
        if (action === 'auth.account.findByWebId') {
          return accounts.includes(params.webId) ? { webId: params.webId } : null;
        }
        expect(action).toBe('signature.generateSignatureHeaders');
        expect(params).toMatchObject({ url, method: 'GET', actorUri: signAs });
        return { Date: new Date().toUTCString(), Signature: `keyId="${params.actorUri}#main-key",signature="x"` };
      },
      service: { logger: { warn: (...args: unknown[]) => warned.push(args) } }
    };
    const warned: unknown[][] = [];
    const response = await fetchSignerDocument(ctx, url, signAs);
    return { status: response.status, calls, warned };
  }

  test('a refused fetch is logged with its host, status and whether it was signed, and nothing else', async () => {
    let { warned } = await get(`${origin}/users/carol`, undefined);
    expect(warned).toEqual([
      [
        '[Keys] Could not fetch a signer document',
        { host: new URL(origin).host, status: 401, signed: false, unsigned: 'no_pod_named' }
      ]
    ]);
    ({ warned } = await get(`${origin}/refuse/carol`, 'https://pods.example/alice'));
    expect(warned).toEqual([
      ['[Keys] Could not fetch a signer document', { host: new URL(origin).host, status: 401, signed: true }]
    ]);
    ({ warned } = await get(`${origin}/users/carol`, 'https://pods.example/mallory'));
    expect(warned[0]![1]).toMatchObject({ signed: false, unsigned: 'not_this_providers_account' });
    expect(JSON.stringify(warned)).not.toContain('signature=');
    ({ warned } = await get(`${origin}/users/carol`, 'https://pods.example/alice'));
    expect(warned).toEqual([]);
  });

  test('fetches unsigned when no Pod is named, and the refusal stands', async () => {
    const { status, calls } = await get(`${origin}/users/carol`, undefined);
    expect(status).toBe(401);
    expect(calls).toEqual([]);
    expect(seen).toEqual([{ url: '/users/carol', signature: null, accept: patch.ACCEPT }]);
  });

  test('named a Pod of this provider, signs as it and the server answers', async () => {
    const { status, calls } = await get(`${origin}/users/carol`, 'https://pods.example/alice');
    expect(status).toBe(200);
    expect(calls).toEqual(['auth.account.findByWebId', 'signature.generateSignatureHeaders']);
    expect(seen[0]!.signature).toContain('keyId="https://pods.example/alice#main-key"');
    expect(seen[0]!.accept).toBe(patch.ACCEPT);
  });

  test('never signs as an account that is not this provider’s, nor for a document on its own origin', async () => {
    let { status, calls } = await get(`${origin}/users/carol`, 'https://pods.example/mallory');
    expect(status).toBe(401);
    expect(calls).toEqual(['auth.account.findByWebId']);
    expect(seen[0]!.signature).toBeNull();
    ({ status, calls } = await get(`${origin}/users/carol`, `${origin}/users/alice`, [`${origin}/users/alice`]));
    expect(status).toBe(401);
    expect(calls).toEqual([]);
    expect(seen[0]!.signature).toBeNull();
  });
});

describe('patched SemApps fetches that follow a delivery (objects, replied-to and quoted posts, actors)', () => {
  // A server with authorized fetch: everything it serves needs a signature.
  const http: typeof import('http') = require('http');
  let server: Server;
  let origin: string;
  let seen: SeenRequest[];

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      seen.push({ url: req.url, signature: req.headers.signature || null });
      res.writeHead(req.headers.signature ? 200 : 401, { 'content-type': 'application/activity+json' });
      res.end(req.headers.signature ? JSON.stringify({ id: `${origin}${req.url}`, type: 'Note' }) : '{}');
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  // server.close passes its error, if any, on to resolve.
  afterAll(() => new Promise<Error | void>(resolve => (server ? server.close(resolve) : resolve())));

  // The helper both patches add, taken from the patched source and run on its own.
  function podSigner() {
    const source = patch.patchRemoteGetNetwork(pristine('remoteGetNetwork')).source;
    const start = source.indexOf('async function datasetPodSigner');
    const end = source.indexOf('const Schema = {');
    // eslint-disable-next-line no-new-func
    return new Function(`${source.slice(start, end)}\nreturn datasetPodSigner;`)();
  }

  function ctxFor(
    dataset: string | undefined,
    accounts: Record<string, string> = { alice: 'https://pods.example/alice' }
  ) {
    const calls: [string, CallParams][] = [];
    return {
      calls,
      meta: { dataset },
      call: async (action: string, params: CallParams) => {
        calls.push([action, params]);
        if (action === 'auth.account.findByUsername') {
          return accounts[params.username] ? { webId: accounts[params.username] } : null;
        }
        throw new Error(`unexpected ${action}`);
      }
    };
  }

  test('the Pod that signs is the one whose dataset the call is for, only for this provider and another origin', async () => {
    const datasetPodSigner = podSigner();
    expect(await datasetPodSigner(ctxFor('alice'), `${origin}/notes/1`)).toBe('https://pods.example/alice');
    expect(await datasetPodSigner(ctxFor('mallory'), `${origin}/notes/1`)).toBeNull();
    expect(await datasetPodSigner(ctxFor(undefined), `${origin}/notes/1`)).toBeNull();
    expect(await datasetPodSigner(ctxFor('settings'), `${origin}/notes/1`)).toBeNull();
    expect(await datasetPodSigner(ctxFor('alice'), 'https://pods.example/bob')).toBeNull();
  });

  test('a remote object refused unsigned is fetched again signed as the Pod, and other refusals stand', async () => {
    const source = patch.patchRemoteGetNetwork(pristine('remoteGetNetwork')).source;
    const unsigned = source.slice(source.indexOf('        else {\n            let response = await fetch(resourceUri'));
    // Only after a 401 or 403, through the signing proxy, as the dataset's Pod.
    expect(unsigned).toMatch(/response\.status === 401 \|\| response\.status === 403/u);
    expect(unsigned).toContain("ctx.call('signature.proxy.query', {");
    expect(unsigned).toContain('actorUri: podSigner');
    // Answered or refused again, the signed result is the result: no third fetch.
    expect(unsigned).toMatch(
      /if \(signed\.ok\)\s+return signed\.body;\s+throw new MoleculerError\(signed\.statusText, signed\.status\);/u
    );
    // A webId of this provider still goes through the proxy first, as before.
    expect(source).toContain("webId !== 'system' &&");
  });

  test('a remote actor refused unsigned is fetched again signed as the Pod', async () => {
    const source = patch.patchActor(pristine('actor')).source;
    const fetchPart = source.slice(source.indexOf('let response = await fetch(actorUri, { headers });'));
    expect(fetchPart).toMatch(/if \(!signer && \(response\.status === 401 \|\| response\.status === 403\)\)/u);
    expect(fetchPart).toContain('const podSigner = await datasetPodSigner(ctx, actorUri);');
    expect(fetchPart).toContain(
      "ctx.call('signature.generateSignatureHeaders', { url: actorUri, method: 'GET', actorUri: podSigner })"
    );
    // Run the retry against the refusing server: unsigned first, then signed as alice.
    seen = [];
    const datasetPodSigner = podSigner();
    const ctx = ctxFor('alice');
    const url = `${origin}/users/carol`;
    let response = await fetch(url);
    if (response.status === 401) {
      const signer = await datasetPodSigner(ctx, url);
      response = await fetch(url, { headers: { Signature: `keyId="${signer}#main-key"` } });
    }
    expect(response.status).toBe(200);
    expect(seen.map(r => Boolean(r.signature))).toEqual([false, true]);
  });
});
