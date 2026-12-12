'use strict';

const fs = require('fs');
const path = require('path');
const { generateKeyPairSync, createSign } = require('crypto');
const patch = require('../scripts/patch-semapps-activitypub-remote-federation');
const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch');
const { pristine, patchedChain, loadPatchedModule } = require('./support/apdm-semapps-1.3.6');

const backend = path.resolve(__dirname, '..');

describe('SemApps remote federation patch', () => {
  test('patches the pristine actor, the chained outbox and the signature service into valid modules', () => {
    const chain = patchedChain({ until: 'inbound' });
    for (const [patcher, source] of [
      [patch.patchActor, pristine('actor')],
      [patch.patchOutbox, chain.outbox],
      [patch.patchSignature, pristine('httpSignatures')],
      [patch.patchKeys, pristine('keys')]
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
    expect(handler.split(JSON.stringify(patch.ACCEPT)).length - 1).toBe(2);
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
    const chain = scripts.postinstall.split('&&').map(command => command.trim());
    const own = chain.indexOf('node scripts/patch-semapps-activitypub-remote-federation.js');
    expect(own).toBeGreaterThan(chain.indexOf('node scripts/patch-semapps-activitypub-inbound-combined-write.js'));
    const dockerfile = fs.readFileSync(path.resolve(backend, '../docker/backend.dockerfile'), 'utf8');
    expect(dockerfile).toContain('backend/scripts/patch-semapps-activitypub-remote-federation.js');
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
  let service;
  let fetched;

  beforeAll(() => {
    service = loadPatchedModule('httpSignatures', patchedChain().httpSignatures);
  });

  function signedHeaders({ keyId, algorithm, privateKey = signer.privateKey }) {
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
  function verify(headers, keys, actors = {}) {
    fetched = [];
    return service.actions.verifyHttpSignature.handler.call(service, {
      params: { url: 'https://pods.example/alice', path: '/alice', method: 'GET', headers },
      call: async (action, params, opts) => {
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
    const victimActor = publicKey => ({ id: VICTIM, type: 'Person', publicKey });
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
