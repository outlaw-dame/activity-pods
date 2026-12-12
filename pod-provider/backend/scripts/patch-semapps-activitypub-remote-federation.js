'use strict';

// SemApps 1.3.6 talks to other ActivityPub servers in three ways that most of them refuse:
//
//  - activitypub.actor.get fetches a remote actor unsigned, with `Accept: application/json`. Servers
//    with authorized fetch (GoToSocial, Bonfire) answer 401, so no inbox is found, and servers that
//    content-negotiate (Misskey, Castopod, Inkwell) redirect to their HTML profile page.
//  - The native remotePost queue resolves the recipient's inbox as 'system', so that fetch can't be
//    signed either, and it POSTs with `Content-Type: application/json`, which Friendica answers 415.
//  - signature.generateSignatureHeaders signs with keyId = <actor>. Pods present their key at
//    <actor>#main-key (middlewares/actor-main-key.mts), as Mastodon does; Akkoma requires the keyId to
//    equal publicKey.id and Bonfire only resolves the fragment form.
//
// This patch fetches remote actors as ActivityPub documents, signed on behalf of the local actor the
// call names (never 'system', never a remote actor), resolves the remotePost inbox on behalf of the
// sending actor, POSTs as application/activity+json, and signs with <actor>#main-key. A signing failure
// falls back to the unsigned fetch, and a non-JSON answer reads as "no actor", as a 404 already does.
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
                            new URL(webId).origin !== new URL(actorUri).origin &&
                            !(await ctx.call('ldp.remote.isRemote', { resourceUri: webId }))) {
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
  patchSource(source, [[SIGNATURE_KEY_ID_BEFORE, SIGNATURE_KEY_ID_AFTER]], `${LABEL} http-signatures.js`);

function applyPatch() {
  const results = [
    ['@semapps/activitypub', ACTOR_PATH, patchActor],
    ['@semapps/activitypub', OUTBOX_PATH, patchOutbox],
    ['@semapps/crypto', SIGNATURE_PATH, patchSignature]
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
    `[ActivityPods] ${results.some(r => r.changed) ? 'patched' : 'verified'} SemApps remote federation (signed actor fetch, activity+json, #main-key)\n`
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
  applyPatch
};
