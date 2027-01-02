'use strict';

// SemApps ActivityPub 1.3.6 answers a remote Follow with an Accept whose object is the received Follow
// (activitypub.follow), but activitypub.outbox.post persists the activity and reads it back before delivering
// it, and the read-back gives the Follow, which the Pod does not store, as a bare URI. So the Accept other
// servers receive says only `"object": "<their follow id>"`. Mastodon looks that id up, but servers that read
// the embedded Follow do nothing with it: WAFRN (queueProcessors/processors/accept.ts) only marks a follow
// accepted when `object.type === 'Follow'`, so a WAFRN user's follow of a Pod stayed pending forever. Mastodon
// itself sends the whole Follow in its Accepts and Rejects.
//
// With this patch (default ON, kill switch APDM_EMBED_ANSWERED_FOLLOW=false) the Accept or Reject that is
// delivered and handed to the sidecar carries the Follow it answers, exactly as the outbox post received it,
// when the read-back reduced it to that Follow's id. It is applied after the outbox side effects, so what is
// stored and every side effect stay as they were; only the outgoing copy changes.
//
// The same read-back gives an Undo's object as the id of the Pod's own Follow, Like, Announce or Block. Misskey,
// Friendica, Inkwell and WAFRN then fetch that id to learn what is undone, and the Pod refuses the fetch, because
// its activities are readable only by their recipients and the fetch is unsigned or signed by the remote server's
// own actor. So an unfollow from a Pod never reached those servers, and the Pod kept receiving the followee's
// followers-only posts. With this patch (default ON, kill switch APDM_EMBED_UNDONE_ACTIVITY=false) a delivered
// Undo carries the activity it undoes, as Mastodon sends it, when that activity is this actor's own and is one of
// those four types. Storage and side effects are unchanged here too.
//
// A QuoteRequest names the quoting post in `instrument`. The Pod posts it as that post's id, and the read-back keeps
// it so. Friendica reads the quote only from an embedded post: it looks for an `instrument` of type Note, and with
// none it fails the request with an error (Processor::processQuoteRequest passes it a null id). Mastodon sends the
// quoting post embedded too. With this patch (default ON, kill switch APDM_EMBED_QUOTE_INSTRUMENT=false) a delivered
// QuoteRequest carries the quoting post when that post is this actor's own, public, and quotes the request's
// object. A followers-only or direct post is never embedded, because the quoted author is outside its audience.
// Only ActivityStreams terms and the quote link are copied, under a context that defines them.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const { SEMAPPS_VERSION, assertModuleSyntax, countOccurrences, locatePinnedFile, writeIfChanged } =
  require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[APDM]';
const PACKAGE = '@semapps/activitypub';
const VERSION = SEMAPPS_VERSION;
const MARKER = 'APDM_EMBED_ANSWERED_FOLLOW_V1';
const ENV = 'APDM_EMBED_ANSWERED_FOLLOW';
const OUTBOX_PATH = 'services/activitypub/subservices/outbox.js';
const UNDO_MARKER = 'APDM_EMBED_UNDONE_ACTIVITY_V1';
const UNDO_ENV = 'APDM_EMBED_UNDONE_ACTIVITY';
const QUOTE_MARKER = 'APDM_EMBED_QUOTE_INSTRUMENT_V1';
const QUOTE_ENV = 'APDM_EMBED_QUOTE_INSTRUMENT';

const PERSIST_BEFORE = `                    let { capability, ...activityToPersist } = activity;
`;

const PERSIST_AFTER = `                    let { capability, ...activityToPersist } = activity;
                    // ${MARKER}: the object as posted, before the read-back below can reduce it to its id.
                    var apdmPostedObject = activityToPersist.object;
`;

const SIDE_EFFECTS_BEFORE = `                    // TODO unprocess objects
                    throw e;
                }
`;

const SIDE_EFFECTS_AFTER = `                    // TODO unprocess objects
                    throw e;
                }
                // ${MARKER}: deliver an Accept or Reject with the Follow it answers, as Mastodon does, when the
                // read-back reduced that Follow to its id. Storage and side effects above are unchanged.
                if (process.env.${ENV} !== 'false' &&
                    typeof apdmPostedObject !== 'undefined' &&
                    apdmPostedObject && typeof apdmPostedObject === 'object' && !Array.isArray(apdmPostedObject) &&
                    typeof activity.object === 'string' &&
                    (apdmPostedObject.id || apdmPostedObject['@id']) === activity.object &&
                    arrayOf(getType(activity)).some(type => type === 'Accept' || type === 'Reject') &&
                    arrayOf(getType(apdmPostedObject)).includes('Follow')) {
                    const { '@context': apdmIgnoredContext, ...apdmAnsweredFollow } = apdmPostedObject;
                    activity = { ...activity, object: apdmAnsweredFollow };
                }
                // ${UNDO_MARKER}: deliver an Undo with the activity it undoes, as Mastodon does, when the read-back
                // gives that activity as its id. Servers that fetch the id are refused, so they would drop the Undo.
                if (process.env.${UNDO_ENV} !== 'false' &&
                    transient !== true &&
                    typeof activity.object === 'string' &&
                    typeof this.settings.baseUri === 'string' &&
                    activity.object.startsWith(this.settings.baseUri) &&
                    arrayOf(getType(activity)).includes('Undo')) {
                    try {
                        const apdmUndone = await ctx.call('activitypub.activity.get', {
                            resourceUri: activity.object,
                            webId: 'system'
                        });
                        const apdmUndoneActor = apdmUndone && apdmUndone.actor && typeof apdmUndone.actor === 'object'
                            ? apdmUndone.actor.id || apdmUndone.actor['@id']
                            : apdmUndone && apdmUndone.actor;
                        if (apdmUndone && typeof apdmUndone === 'object' && !Array.isArray(apdmUndone) &&
                            (apdmUndone.id || apdmUndone['@id']) === activity.object &&
                            apdmUndoneActor === actorUri &&
                            arrayOf(getType(apdmUndone)).some(type => ['Follow', 'Like', 'Announce', 'Block'].includes(type))) {
                            const { '@context': apdmIgnoredUndoneContext, ...apdmUndoneActivity } = apdmUndone;
                            activity = { ...activity, object: apdmUndoneActivity };
                        }
                    }
                    catch (e) {
                        this.logger.warn('[APDM] could not embed the undone activity ' + activity.object + ': ' + (e && e.message));
                    }
                }
                // ${QUOTE_MARKER}: deliver a QuoteRequest with the quoting post in it, as Mastodon sends it, when that
                // post is this actor's own and public. Friendica reads the quote only from the embedded post.
                if (process.env.${QUOTE_ENV} !== 'false' &&
                    typeof activity.instrument === 'string' &&
                    typeof this.settings.baseUri === 'string' &&
                    activity.instrument.startsWith(this.settings.baseUri) &&
                    arrayOf(getType(activity)).includes('QuoteRequest')) {
                    try {
                        const apdmIdOf = value => value && typeof value === 'object' ? value.id || value['@id'] : value;
                        const apdmPost = await ctx.call('ldp.resource.get', {
                            resourceUri: activity.instrument,
                            accept: MIME_TYPES.JSON,
                            webId: 'system'
                        });
                        const apdmAudience = arrayOf(apdmPost && apdmPost.to).concat(arrayOf(apdmPost && apdmPost.cc)).map(apdmIdOf);
                        const apdmPublic = apdmAudience.some(value => value === 'https://www.w3.org/ns/activitystreams#Public' || value === 'as:Public' || value === 'Public');
                        const apdmQuoted = apdmPost && ['quote', 'https://w3id.org/fep/044f#quote', 'quoteUrl', 'as:quoteUrl',
                            'https://www.w3.org/ns/activitystreams#quoteUrl', 'quoteUri', 'fedibird:quoteUri', 'http://fedibird.com/ns#quoteUri',
                            '_misskey_quote', 'misskey:_misskey_quote', 'https://misskey-hub.net/ns#_misskey_quote']
                            .map(key => apdmIdOf(arrayOf(apdmPost[key])[0])).find(value => typeof value === 'string');
                        if (apdmPost && typeof apdmPost === 'object' && !Array.isArray(apdmPost) &&
                            apdmIdOf(apdmPost) === activity.instrument &&
                            apdmIdOf(apdmPost.attributedTo) === actorUri &&
                            apdmPublic &&
                            apdmQuoted === apdmIdOf(activity.object)) {
                            const apdmInstrument = { id: activity.instrument, type: getType(apdmPost) };
                            for (const key of ['attributedTo', 'content', 'contentMap', 'name', 'summary', 'sensitive', 'published',
                                'updated', 'to', 'cc', 'url', 'inReplyTo', 'attachment', 'tag']) {
                                if (apdmPost[key] !== undefined) apdmInstrument[key] = apdmPost[key];
                            }
                            apdmInstrument.quote = apdmQuoted;
                            apdmInstrument.quoteUri = apdmQuoted;
                            apdmInstrument._misskey_quote = apdmQuoted;
                            activity = {
                                ...activity,
                                '@context': arrayOf(activity['@context'] || 'https://www.w3.org/ns/activitystreams').concat([{
                                    quote: { '@id': 'https://w3id.org/fep/044f#quote', '@type': '@id' },
                                    quoteUri: { '@id': 'http://fedibird.com/ns#quoteUri', '@type': '@id' },
                                    _misskey_quote: { '@id': 'https://misskey-hub.net/ns#_misskey_quote', '@type': '@id' }
                                }]),
                                instrument: apdmInstrument
                            };
                        }
                    }
                    catch (e) {
                        this.logger.warn('[APDM] could not embed the quoting post ' + activity.instrument + ': ' + (e && e.message));
                    }
                }
`;

function patchOutbox(source: string) {
  const anchors: [before: string, after: string][] = [
    [PERSIST_BEFORE, PERSIST_AFTER],
    [SIDE_EFFECTS_BEFORE, SIDE_EFFECTS_AFTER]
  ];
  if (source.includes(MARKER)) {
    for (const [before, after] of anchors) {
      if (countOccurrences(source, after) !== 1) throw new Error('Pinned outbox embed-answered-follow patch drifted');
      // The SIDE_EFFECTS anchor is a prefix of its replacement, so only the replacement is checked for it.
      if (before === PERSIST_BEFORE && countOccurrences(source, before) !== 1) {
        throw new Error('Pinned outbox embed-answered-follow patch drifted');
      }
    }
    if (
      countOccurrences(source, MARKER) !== 2 ||
      countOccurrences(source, UNDO_MARKER) !== 1 ||
      countOccurrences(source, QUOTE_MARKER) !== 1
    ) {
      throw new Error('Pinned outbox embed-answered-follow patch drifted');
    }
    assertModuleSyntax(source, `${LABEL} activitypub.outbox.post`);
    return { source, changed: false };
  }
  let result = source;
  for (const [before, after] of anchors) {
    if (countOccurrences(result, before) !== 1) {
      throw new Error('Pinned activitypub.outbox.post changed; refusing embed-answered-follow patch');
    }
    result = result.replace(before, () => after);
  }
  assertModuleSyntax(result, `${LABEL} activitypub.outbox.post`);
  return { source: result, changed: true };
}

function applyPatch() {
  const { file } = locatePinnedFile(PACKAGE, OUTBOX_PATH, { label: LABEL });
  const original = fs.readFileSync(file, 'utf8');
  const result = patchOutbox(original);
  writeIfChanged(file, original, result.source);
  process.stdout.write(
    `${LABEL} ${result.changed ? 'patched' : 'verified'} answered Follow embedded in delivered Accept/Reject (default ON, ${ENV}=false opts out) undone activity in delivered Undo (default ON, ${UNDO_ENV}=false opts out) and public quoting post in delivered QuoteRequest (default ON, ${QUOTE_ENV}=false opts out)\n`
  );
  return { file, changed: result.changed };
}

if (require.main === module) applyPatch();
module.exports = {
  PACKAGE,
  VERSION,
  MARKER,
  ENV,
  OUTBOX_PATH,
  UNDO_MARKER,
  UNDO_ENV,
  QUOTE_MARKER,
  QUOTE_ENV,
  PERSIST_BEFORE,
  PERSIST_AFTER,
  SIDE_EFFECTS_BEFORE,
  SIDE_EFFECTS_AFTER,
  patchOutbox,
  applyPatch
};
