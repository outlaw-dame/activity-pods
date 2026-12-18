'use strict';

// SemApps 1.3.6 talks to other ActivityPub servers in three ways that most of them refuse:
//
//  - activitypub.actor.get fetches a remote actor unsigned, with `Accept: application/json`. Servers
//    with authorized fetch (GoToSocial, Bonfire) answer 401, so no inbox is found, and servers that
//    content-negotiate (Misskey, Castopod, Inkwell) redirect to their HTML profile page.
//  - The native remotePost queue resolves the recipient's inbox as 'system', so that fetch can't be
//    signed either, and it POSTs with `Content-Type: application/json`, which Friendica answers 415.
//  - keys.getRemotePublicKeys, which verifies a signed request (say, a server fetching a Pod's actor
//    with authorized fetch), fetches the signer's actor with `Accept: application/json` too. Inkwell
//    answers with its HTML page and the JSON parse error fails the request with a 500.
//  - signature.verifyHttpSignature hands the Signature header to http-signature, which refuses
//    algorithm="hs2019" (GoToSocial, and others following the current draft), so their signed fetch of a
//    Pod's actor fails with a 500. It also takes the signer to be the keyId minus its fragment, so a
//    GoToSocial keyId (<actor>/main-key) names a "signer" that is not an actor. hs2019 with an RSA key is
//    verified as rsa-sha256, and the signer is the controller of the exact key the keyId names (or the
//    keyId itself, when it names the actor, as SemApps peers sign), on the keyId's origin; when the key
//    document is not the controller's own, the controller's document must list that exact key (fetched
//    signed as the Pod the request is addressed to, since GoToSocial refuses unsigned actor fetches).
//    keys.getRemotePublicKeys also drops a key typed anything but rsa#RSAKey, and Misskey types its key
//    "Key", so no Misskey signature verified; a key with a PEM is kept (the verifier checks it is RSA).
//  - signature.generateSignatureHeaders signs with keyId = <actor>. Pods present their key at
//    <actor>#main-key (middlewares/actor-main-key.mts), as Mastodon does; Akkoma requires the keyId to
//    equal publicKey.id and Bonfire only resolves the fragment form.
//
// This patch fetches remote actors as ActivityPub documents, signed on behalf of the webId the call
// names when that is an account of this provider (never 'system', never a remote actor), resolves the
// remotePost inbox on behalf of the sending actor, POSTs as application/activity+json, and signs with
// <actor>#main-key. A signing failure falls back to the unsigned fetch, and a non-JSON answer reads as
// "no actor", as a 404 already does.
const fs = require('fs');
const {
  SEMAPPS_VERSION,
  assertModuleSyntax,
  locatePinnedFile,
  replaceExactlyOnce,
  writeIfChanged
} = require('./lib/semapps-dist-patch');

const LABEL = '[ActivityPods remote federation]';
const MARKER = 'ACTIVITYPODS_REMOTE_FEDERATION_V1';
const ACCEPT = 'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams"';

const ACTOR_PATH = 'services/activitypub/subservices/actor.js';
const OUTBOX_PATH = 'services/activitypub/subservices/outbox.js';
const SIGNATURE_PATH = 'signature/http-signatures.js';
const KEYS_PATH = 'keys/keys.js';

const ACTOR_FETCH_BEFORE = `                else {
                    const response = await fetch(actorUri, { headers: { Accept: 'application/json' } });
                    if (!response.ok)
                        return false;
                    const actor = await response.json();
                    return actor;
                }`;

const ACTOR_FETCH_AFTER = `                else {
                    // ${MARKER}: fetch the remote actor as an ActivityPub document, signed for a local webId.
                    const headers = { Accept: ${JSON.stringify(ACCEPT)} };
                    let signer = null;
                    try {
                        if (typeof webId === 'string' &&
                            /^https?:\\/\\//u.test(webId) &&
                            new URL(webId).origin !== new URL(actorUri).origin) {
                            // Sign only as an account of this provider. (ldp.remote.isRemote can't answer this
                            // without the webId's dataset in a Pod provider.)
                            const account = await ctx.call('auth.account.findByWebId', { webId });
                            if (account && account.webId === webId)
                                signer = webId;
                        }
                    }
                    catch {
                        signer = null;
                    }
                    if (signer) {
                        try {
                            Object.assign(headers, await ctx.call('signature.generateSignatureHeaders', { url: actorUri, method: 'GET', actorUri: signer }));
                        }
                        catch (error) {
                            this.logger.warn(\`Fetching \${actorUri} unsigned: signing for \${signer} failed: \${error && error.message}\`);
                        }
                    }
                    const response = await fetch(actorUri, { headers });
                    if (!response.ok)
                        return false;
                    try {
                        return await response.json();
                    }
                    catch {
                        return false;
                    }
                }`;

const OUTBOX_INBOX_BEFORE = `                const recipientInbox = await this.broker.call('activitypub.actor.getCollectionUri', {
                    actorUri: recipientUri,
                    predicate: 'inbox',
                    webId: 'system'
                });
                if (!recipientInbox) {`;

const OUTBOX_INBOX_AFTER = `                const recipientInbox = await this.broker.call('activitypub.actor.getCollectionUri', {
                    actorUri: recipientUri,
                    predicate: 'inbox',
                    webId: typeof activity.actor === 'string' ? activity.actor : 'system' // ${MARKER}
                });
                if (!recipientInbox) {`;

const OUTBOX_CONTENT_TYPE_BEFORE = `                        'Content-Type': 'application/json',`;
const OUTBOX_CONTENT_TYPE_AFTER = `                        'Content-Type': 'application/activity+json', // ${MARKER}`;

const SIGNATURE_IMPORT_BEFORE = `import { createSign, createHash } from 'crypto';`;
const SIGNATURE_IMPORT_AFTER = `import { createSign, createHash, createPublicKey } from 'crypto';`;

const SIGNATURE_HELPER_BEFORE = `const HttpSignatureService = {`;
const SIGNATURE_HELPER_AFTER = `// ${MARKER}: http-signature refuses algorithm="hs2019"; with an RSA key it is rsa-sha256.
function normalizeHs2019RsaSignatureAlgorithm(headers) {
    const signature = headers.signature;
    if (typeof signature !== 'string')
        return headers;
    const algorithmParameters = signature.match(/(?:^|,)\\s*algorithm\\s*=\\s*(?:"[^"]*"|[^,\\s]+)/giu) || [];
    if (algorithmParameters.length > 1)
        throw new Error('Multiple HTTP Signature algorithm parameters are not supported');
    if (algorithmParameters.length !== 1 || !/algorithm\\s*=\\s*"?hs2019"?$/iu.test(algorithmParameters[0]))
        return headers;
    return {
        ...headers,
        signature: signature.replace(algorithmParameters[0], algorithmParameters[0].replace(/hs2019/iu, 'rsa-sha256'))
    };
}
// ${MARKER}: does the controller's own actor document list the key? Servers with authorized fetch
// (GoToSocial) answer an unsigned actor GET with 401, and a Pod provider has no instance actor, so the
// fetch is signed as the Pod the verified request is addressed to, as other fetches on a Pod's behalf are.
// That server then fetches the Pod's key with a request signed by the same key: while a check for a
// controller is in flight, a nested check for it fails at once (the nested read is public, so it is
// answered as anonymous) instead of waiting on itself. A confirmed key is remembered for ten minutes.
const CONTROLLER_KEY_TTL_MS = 10 * 60 * 1000;
const CONTROLLER_KEY_CACHE_MAX = 1000;
const confirmedControllerKeys = new Map();
const controllerChecksInFlight = new Set();
async function controllerListsKey(ctx, requestPath, controllerUri, keyId, publicKeyPem) {
    const cacheKey = JSON.stringify([controllerUri, keyId, publicKeyPem]);
    const confirmedUntil = confirmedControllerKeys.get(cacheKey);
    if (confirmedUntil !== undefined) {
        if (confirmedUntil > Date.now())
            return true;
        confirmedControllerKeys.delete(cacheKey);
    }
    if (controllerChecksInFlight.has(controllerUri))
        return false;
    const lists = (document) => {
        if (!document || typeof document !== 'object')
            return false;
        if ((document.id || document['@id']) !== controllerUri)
            return false;
        return [].concat(document.publicKey || []).some((listed) => {
            if (typeof listed === 'string')
                return listed === keyId;
            if (!listed || typeof listed !== 'object' || (listed.id || listed['@id']) !== keyId)
                return false;
            const owner = listed.controller || listed.owner;
            if (owner !== undefined && owner !== controllerUri)
                return false;
            return listed.publicKeyPem === undefined || listed.publicKeyPem === publicKeyPem;
        });
    };
    controllerChecksInFlight.add(controllerUri);
    try {
        let signer = 'system';
        try {
            const [username] = new URL(requestPath, 'http://request.invalid').pathname.split('/').filter(Boolean);
            if (username) {
                const account = await ctx.call('auth.account.findByUsername', { username: decodeURIComponent(username) });
                if (account && typeof account.webId === 'string' && /^https?:\\/\\//u.test(account.webId))
                    signer = account.webId;
            }
        }
        catch (e) {
            signer = 'system';
        }
        const controller = await ctx.call('activitypub.actor.get', { actorUri: controllerUri, webId: signer }, { meta: { dataset: undefined, webId: signer } });
        const listed = lists(controller);
        if (listed) {
            if (confirmedControllerKeys.size >= CONTROLLER_KEY_CACHE_MAX)
                confirmedControllerKeys.delete(confirmedControllerKeys.keys().next().value);
            confirmedControllerKeys.set(cacheKey, Date.now() + CONTROLLER_KEY_TTL_MS);
        }
        return listed;
    }
    catch (e) {
        return false;
    }
    finally {
        controllerChecksInFlight.delete(controllerUri);
    }
}
const HttpSignatureService = {`;

const SIGNATURE_PARSE_BEFORE = `                const parsedSignature = parseRequest({
                    url: path || url.replace(new URL(url).origin, ''), // URL without domain name
                    method,
                    headers
                });`;
const SIGNATURE_PARSE_AFTER = `                let parsedSignature;
                try {
                    parsedSignature = parseRequest({
                        url: path || url.replace(new URL(url).origin, ''), // URL without domain name
                        method,
                        headers: normalizeHs2019RsaSignatureAlgorithm(headers) // ${MARKER}
                    });
                }
                catch (e) {
                    // ${MARKER}: a malformed, expired or unsupported signature is not a valid one (401, not 500).
                    return { isValid: false };
                }`;

const SIGNATURE_VERIFY_BEFORE = `                const [actorUri] = keyId.split('#');
                // TODO: Check if keys are outdated
                const publicKeys = await ctx.call('keys.getRemotePublicKeys', { webId: actorUri, keyType: KEY_TYPES.RSA });
                if (!publicKeys)
                    return { isValid: false };
                // Check, if one of the keys is able to verify the signature.
                const { isValid: keyValid, publicKey: publicKeyPem } = publicKeys
                    .flatMap((key) => key.publicKeyPem || [])
                    .map((pubKeyPem) => {
                    try {
                        return { isValid: verifySignature(parsedSignature, pubKeyPem), publicKey: pubKeyPem };
                    }
                    catch (e) {
                        return { isValid: false };
                    }
                })
                    .find(({ isValid }) => isValid) || { isValid: false, publicKey: null };
                return { isValid: keyValid, actorUri, publicKeyPem };`;
const SIGNATURE_VERIFY_AFTER = `                // ${MARKER}: verify with the exact key the keyId names; its controller is the signer, and only
                // once the controller's own document lists that key.
                const keyDocumentUri = keyId.split('#')[0];
                // TODO: Check if keys are outdated
                const publicKeys = await ctx.call('keys.getRemotePublicKeys', { webId: keyDocumentUri, keyType: KEY_TYPES.RSA });
                if (!publicKeys)
                    return { isValid: false };
                for (const key of publicKeys) {
                    if (typeof key.publicKeyPem !== 'string')
                        continue;
                    const id = key.id || key['@id'];
                    const actorUri = key.controller || key.owner;
                    if (typeof actorUri !== 'string')
                        continue;
                    // The keyId names this key (Mastodon, GoToSocial), or names its controller (SemApps peers).
                    if (id !== keyId && actorUri !== keyId)
                        continue;
                    try {
                        if (new URL(actorUri).origin !== new URL(keyId).origin)
                            continue;
                        if (keyId.includes('#') && actorUri !== keyDocumentUri)
                            continue;
                        if (createPublicKey(key.publicKeyPem).asymmetricKeyType !== 'rsa')
                            continue;
                        if (!verifySignature(parsedSignature, key.publicKeyPem))
                            continue;
                        // A key document that is not the controller's own (GoToSocial's <actor>/main-key) only claims
                        // its controller: the controller's document has to list this exact key.
                        if (actorUri !== keyDocumentUri &&
                            !(await controllerListsKey(ctx, path || url, actorUri, keyId, key.publicKeyPem)))
                            continue;
                        return { isValid: true, actorUri, publicKeyPem: key.publicKeyPem };
                    }
                    catch (e) {
                        continue;
                    }
                }
                return { isValid: false };`;

const SIGNATURE_KEY_ID_BEFORE = `                    keyId: actorUri,`;
const SIGNATURE_KEY_ID_AFTER = `                    keyId: (() => {
                        // ${MARKER}: Pods present their key at <actor>#main-key, as Mastodon does.
                        try {
                            const parsed = new URL(actorUri);
                            return (parsed.protocol === 'https:' || parsed.protocol === 'http:') &&
                                !parsed.hash && !parsed.username && !parsed.password
                                ? \`\${actorUri}#main-key\`
                                : actorUri;
                        }
                        catch {
                            return actorUri;
                        }
                    })(),`;

const KEYS_ACTOR_FETCH_BEFORE = `                let response = await fetch(webId, { headers: { Accept: 'application/json' } });
                if (!response.ok)
                    return false;
                const actor = await response.json();`;
const KEYS_ACTOR_FETCH_AFTER = `                // ${MARKER}: fetch the signer as an ActivityPub document; a non-JSON page means no keys.
                let response = await fetch(webId, { headers: { Accept: ${JSON.stringify(ACCEPT)} } });
                if (!response.ok)
                    return false;
                let actor;
                try {
                    actor = await response.json();
                }
                catch {
                    return false;
                }`;

const KEYS_DIRECT_DOCUMENT_BEFORE = `                let keyObjects = arrayOf(actor?.publicKey).concat(arrayOf(actor?.assertionMethod));`;
const KEYS_DIRECT_DOCUMENT_AFTER = `                let keyObjects = arrayOf(actor?.publicKey).concat(arrayOf(actor?.assertionMethod));
                // ${MARKER}: a keyId may dereference to the key document itself.
                if (keyObjects.length === 0 &&
                    (actor?.id || actor?.['@id']) === webId &&
                    typeof actor?.publicKeyPem === 'string' &&
                    typeof (actor?.controller || actor?.owner) === 'string') {
                    keyObjects = [actor];
                }`;

const KEYS_RSA_FILTER_BEFORE = `                        return keyObjects.filter(key => {
                            const types = arrayOf(key.type || key['@type']);
                            return types.length === 0 || types.includes(KEY_TYPES.RSA);
                        });`;
const KEYS_RSA_FILTER_AFTER = `                        return keyObjects.filter(key => {
                            const types = arrayOf(key.type || key['@type']);
                            // ${MARKER}: Misskey types its key "Key"; a PEM key is checked as RSA where it is used.
                            return types.length === 0 || types.includes(KEY_TYPES.RSA) || typeof key.publicKeyPem === 'string';
                        });`;

const KEYS_KEY_FETCH_BEFORE = `                        response = await fetch(k, { headers: { Accept: 'application/json' } });
                        if (!response.ok)
                            return false;
                        const dereferencedKey = await response.json();`;
const KEYS_KEY_FETCH_AFTER = `                        response = await fetch(k, { headers: { Accept: ${JSON.stringify(ACCEPT)} } }); // ${MARKER}
                        if (!response.ok)
                            return false;
                        let dereferencedKey;
                        try {
                            dereferencedKey = await response.json();
                        }
                        catch {
                            return false;
                        }`;

function patchSource(source, replacements, label) {
  if (source.includes(MARKER)) {
    for (const [, after] of replacements) {
      if (!source.includes(after)) throw new Error(`${label} marker present without the complete patch`);
    }
    return { source, changed: false };
  }
  let patched = source;
  for (const [before, after] of replacements) patched = replaceExactlyOnce(patched, before, after, label);
  return { source: patched, changed: true };
}

const patchActor = source => patchSource(source, [[ACTOR_FETCH_BEFORE, ACTOR_FETCH_AFTER]], `${LABEL} actor.js`);

const patchOutbox = source =>
  patchSource(
    source,
    [
      [OUTBOX_INBOX_BEFORE, OUTBOX_INBOX_AFTER],
      [OUTBOX_CONTENT_TYPE_BEFORE, OUTBOX_CONTENT_TYPE_AFTER]
    ],
    `${LABEL} outbox.js`
  );

const patchSignature = source =>
  patchSource(
    source,
    [
      [SIGNATURE_IMPORT_BEFORE, SIGNATURE_IMPORT_AFTER],
      [SIGNATURE_HELPER_BEFORE, SIGNATURE_HELPER_AFTER],
      [SIGNATURE_KEY_ID_BEFORE, SIGNATURE_KEY_ID_AFTER],
      [SIGNATURE_PARSE_BEFORE, SIGNATURE_PARSE_AFTER],
      [SIGNATURE_VERIFY_BEFORE, SIGNATURE_VERIFY_AFTER]
    ],
    `${LABEL} http-signatures.js`
  );

const patchKeys = source =>
  patchSource(
    source,
    [
      [KEYS_ACTOR_FETCH_BEFORE, KEYS_ACTOR_FETCH_AFTER],
      [KEYS_DIRECT_DOCUMENT_BEFORE, KEYS_DIRECT_DOCUMENT_AFTER],
      [KEYS_KEY_FETCH_BEFORE, KEYS_KEY_FETCH_AFTER],
      [KEYS_RSA_FILTER_BEFORE, KEYS_RSA_FILTER_AFTER]
    ],
    `${LABEL} keys.js`
  );

function applyPatch() {
  const results = [
    ['@semapps/activitypub', ACTOR_PATH, patchActor],
    ['@semapps/activitypub', OUTBOX_PATH, patchOutbox],
    ['@semapps/crypto', SIGNATURE_PATH, patchSignature],
    ['@semapps/crypto', KEYS_PATH, patchKeys]
  ].map(([pkg, relativePath, patch]) => {
    const { file } = locatePinnedFile(pkg, relativePath, { label: LABEL, expectedVersion: SEMAPPS_VERSION });
    const original = fs.readFileSync(file, 'utf8');
    const result = patch(original);
    assertModuleSyntax(result.source, LABEL);
    return { file, original, ...result };
  });
  // Write only after every file validated, so a refusal never leaves the patch half applied.
  for (const result of results) writeIfChanged(result.file, result.original, result.source);
  process.stdout.write(
    `[ActivityPods] ${results.some(r => r.changed) ? 'patched' : 'verified'} SemApps remote federation (signed actor fetch, activity+json, #main-key, signer key fetch)\n`
  );
  return results.map(({ original, ...rest }) => rest);
}

if (require.main === module) applyPatch();

module.exports = {
  ACCEPT,
  MARKER,
  ACTOR_FETCH_BEFORE,
  ACTOR_FETCH_AFTER,
  OUTBOX_INBOX_BEFORE,
  OUTBOX_INBOX_AFTER,
  OUTBOX_CONTENT_TYPE_BEFORE,
  OUTBOX_CONTENT_TYPE_AFTER,
  SIGNATURE_KEY_ID_BEFORE,
  SIGNATURE_KEY_ID_AFTER,
  patchActor,
  patchOutbox,
  patchSignature,
  patchKeys,
  applyPatch
};
