'use strict';

// Measurement only: counts the triplestore writes, reads and stored quads that each common user action
// causes (post to N followers, like, unlike, reply, boost, follow, unfollow). It drives a running backend
// over the Moleculer transporter and reads the call-path profile that the backend writes when
// SEMAPPS_APDM_FANOUT_CALL_PATH_PROFILE_ENABLED=true (lib/apdm-fanout-call-path-profile.mts).
//
// Usage (inside the backend container, after `apdm-phase8-real-measure.js provision`):
//   node scripts/store-writes-per-action.js <manifest> <action> <samples> <profileJsonl> <resultJson>
// Writes one JSON file per action with every sample and its per-path write counts.

const fs = require('fs');
const path = require('path');
const { ServiceBroker } = require('moleculer');
const { positiveInteger, readJsonLines } = require('./apdm-phase8-real-measure');

const AS = 'https://www.w3.org/ns/activitystreams#';
const AS_PUBLIC = `${AS}Public`;
const ACTIONS = [
  'post-1',
  'post-10',
  'post-100',
  'post-hashtag',
  'like',
  'unlike',
  'reply',
  'boost',
  'follow',
  'unfollow',
  'quote',
  'quote-request',
  'mention',
  'dm'
];
// FEP-044f quote property and QuoteRequest, as full IRIs so they survive whatever context the outbox applies.
const FEP044F = 'https://w3id.org/fep/044f#';
// Recipients that follow the sender in the follow/unfollow samples: past every follower set the posts use.
const FOLLOW_INDEX_START = 100;
const SETTLE_MS = 2_000;
const RECORD_TIMEOUT_MS = 300_000;
const WRITE_ACTIONS = new Set(['triplestore.insert', 'triplestore.update']);
const READ_ACTIONS = new Set(['triplestore.query', 'triplestore.tripleExist']);

const sleep = ms =>
  new Promise(resolve => {
    setTimeout(resolve, ms);
  });

function lastSegment(actionPath) {
  const parts = String(actionPath).split('>');
  return parts[parts.length - 1];
}

async function collectionUri(broker, actor, predicate) {
  const uri = await broker.call(
    'activitypub.actor.getCollectionUri',
    { actorUri: actor.webId, predicate, webId: 'system' },
    { meta: { dataset: actor.username } }
  );
  if (!uri) throw new Error(`No ${predicate} for ${actor.webId}`);
  return uri;
}

async function countQuads(broker, dataset) {
  const run = async query => {
    const rows = await broker.call('triplestore.query', {
      query,
      accept: 'application/json',
      dataset,
      webId: 'system'
    });
    return Number(rows?.[0]?.n?.value ?? 0);
  };
  const defaultGraph = await run('SELECT (COUNT(*) AS ?n) WHERE { ?s ?p ?o }');
  const namedGraphs = await run('SELECT (COUNT(*) AS ?n) WHERE { GRAPH ?g { ?s ?p ?o } }');
  return { defaultGraph, namedGraphs };
}

async function countAll(broker, datasets) {
  const total = { defaultGraph: 0, namedGraphs: 0 };
  for (const dataset of datasets) {
    const counts = await countQuads(broker, dataset);
    total.defaultGraph += counts.defaultGraph;
    total.namedGraphs += counts.namedGraphs;
  }
  return total;
}

async function setFollowers(broker, sender, wanted) {
  const followersUri = await collectionUri(broker, sender, 'followers');
  const rows = await broker.call('triplestore.query', {
    query: `SELECT ?item WHERE { <${followersUri}> <${AS}items> ?item }`,
    accept: 'application/json',
    dataset: sender.username,
    webId: 'system'
  });
  const current = new Set((rows || []).map(row => row.item?.value).filter(Boolean));
  const target = new Set(wanted.map(actor => actor.webId));
  for (const item of current) {
    if (!target.has(item)) {
      await broker.call(
        'activitypub.collection.remove',
        { collectionUri: followersUri, itemUri: item },
        { meta: { webId: 'system' } }
      );
    }
  }
  for (const item of target) {
    if (!current.has(item)) {
      await broker.call(
        'activitypub.collection.add',
        { collectionUri: followersUri, itemUri: item },
        { meta: { webId: 'system' } }
      );
    }
  }
  return followersUri;
}

async function post(broker, actor, activity, requestID) {
  const outbox = actor.outbox || (actor.outbox = await collectionUri(broker, actor, 'outbox'));
  const result = await broker.call(
    'activitypub.outbox.post',
    { collectionUri: outbox, actor: actor.webId, ...activity },
    { meta: { webId: actor.webId, dataset: actor.username }, requestID, timeout: RECORD_TIMEOUT_MS }
  );
  if (!result?.id) throw new Error(`${activity.type} did not return a stored activity`);
  return result;
}

async function waitForRecord(profilePath, requestId) {
  const deadline = Date.now() + RECORD_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const record = readJsonLines(profilePath).find(candidate => candidate?.requestId === requestId);
    if (record) return record;
    await sleep(100);
  }
  throw new Error(`No call-path record for ${requestId} in ${profilePath}`);
}

function summarise(record) {
  let writes = 0;
  let reads = 0;
  let datasetExistChecks = 0;
  const writePaths = {};
  for (const entry of record.actions || []) {
    const name = lastSegment(entry.path);
    if (WRITE_ACTIONS.has(name)) {
      writes += entry.count;
      writePaths[entry.path] = (writePaths[entry.path] || 0) + entry.count;
    } else if (READ_ACTIONS.has(name)) {
      reads += entry.count;
    } else if (name === 'triplestore.dataset.exist') {
      datasetExistChecks += entry.count;
    }
  }
  return {
    writes,
    reads,
    datasetExistChecks,
    triplestoreCalls: record.totalTriplestoreCalls,
    moleculerActions: record.totalActions,
    droppedPaths: record.droppedPaths,
    writePaths
  };
}

/**
 * After a reply: is it in the root post's `context` and `replies` (made on the first reply), and does a
 * fresh post's not-yet-made `replies` and `context` answer an anonymous GET?
 */
async function threadCheck(broker, sender, noteId) {
  await sleep(SETTLE_MS * 3);
  const result = {};
  const meta = { dataset: sender.username, webId: 'system' };
  for (const kind of ['context', 'replies']) {
    try {
      const collection = await broker.call(
        'activitypub.collection.get',
        { resourceUri: `${noteId}/${kind}`, webId: 'system' },
        { meta }
      );
      const items = [].concat(collection?.orderedItems || collection?.items || []);
      result[kind] = { items: items.length, root: items.some(item => (item?.id || item) === noteId) };
    } catch (error) {
      result[kind] = { error: error.message };
    }
  }
  try {
    const fresh = await post(
      broker,
      sender,
      { type: 'Create', to: [AS_PUBLIC], object: { type: 'Note', content: 'Fresh post for the placeholder check' } },
      `spa-thread-check-${Date.now()}`
    );
    const freshId = typeof fresh.object === 'string' ? fresh.object : fresh.object?.id;
    await sleep(SETTLE_MS);
    for (const kind of ['replies', 'context']) {
      const response = await fetch(`${freshId}/${kind}`, { headers: { accept: 'application/activity+json' } });
      const body = await response.json().catch(() => null);
      result[`fresh-${kind}`] = { status: response.status, totalItems: body?.totalItems, type: body?.type };
    }
  } catch (error) {
    result.fresh = { error: error.message };
  }
  process.stdout.write(`[store-writes] thread check: ${JSON.stringify(result)}\n`);
  return result;
}

async function measureOne(broker, profilePath, label, actor, activity, datasets) {
  const requestId = `spa-${label}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  const before = await countAll(broker, datasets);
  const startedAt = Date.now();
  let result;
  try {
    result = await post(broker, actor, activity, requestId);
  } catch (error) {
    // Keep measuring the other samples and actions; the report counts failures per action.
    return { label, requestId, error: String(error && error.message ? error.message : error).slice(0, 400) };
  }
  const record = await waitForRecord(profilePath, requestId);
  const elapsedMs = Date.now() - startedAt;
  // Side-effect jobs can finish after the profile record; let them land before counting stored data.
  await sleep(SETTLE_MS);
  const after = await countAll(broker, datasets);
  return {
    label,
    requestId,
    elapsedMs,
    ...summarise(record),
    quadDelta: {
      defaultGraph: after.defaultGraph - before.defaultGraph,
      namedGraphs: after.namedGraphs - before.namedGraphs
    },
    activityId: result.id
  };
}

async function run({ manifestPath, action, samples, profilePath, resultPath, transporterUrl }) {
  if (!ACTIONS.includes(action)) throw new Error(`action must be one of ${ACTIONS.join(', ')}`);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const { sender, recipients } = manifest;
  const actor = recipients[0];
  const broker = new ServiceBroker({
    nodeID: `store-writes-${process.pid}-${Date.now()}`,
    logger: false,
    transporter: transporterUrl,
    requestTimeout: RECORD_TIMEOUT_MS,
    retryPolicy: { enabled: false }
  });
  await broker.start();
  const out = { action, samples: [] };
  try {
    await broker.waitForServices(['activitypub.outbox', 'activitypub.actor', 'triplestore'], 120_000);

    if (action.startsWith('post-')) {
      // post-hashtag: a hashtag in the text only, as a person types it; the backend adds the Hashtag tag itself.
      const hashtag = action === 'post-hashtag';
      const n = hashtag ? 0 : Number(action.slice(5));
      const followers = recipients.slice(0, n);
      const followersUri = await setFollowers(broker, sender, followers);
      const datasets = [sender.username, ...followers.map(r => r.username)];
      for (let i = 0; i < samples; i += 1) {
        out.samples.push(
          await measureOne(
            broker,
            profilePath,
            `${action}-${i}`,
            sender,
            {
              type: 'Create',
              to: [AS_PUBLIC],
              cc: [followersUri],
              object: {
                type: 'Note',
                content: hashtag ? `Writes per action ${i} #storewrites` : `Writes per action ${action} ${i}`
              }
            },
            datasets
          )
        );
      }
    } else if (action === 'follow' || action === 'unfollow') {
      const datasets = actorIndex => [sender.username, recipients[actorIndex].username];
      for (let i = 0; i < samples; i += 1) {
        const follower = recipients[FOLLOW_INDEX_START + i];
        if (!follower) throw new Error(`Provision at least ${FOLLOW_INDEX_START + samples} recipients`);
        const followActivity = { type: 'Follow', object: sender.webId, to: [sender.webId] };
        if (action === 'follow') {
          out.samples.push(
            await measureOne(
              broker,
              profilePath,
              `follow-${i}`,
              follower,
              followActivity,
              datasets(FOLLOW_INDEX_START + i)
            )
          );
        } else {
          // Setup (not measured): the follow this Undo cancels.
          const follow = await post(broker, follower, followActivity, `spa-setup-follow-${i}-${Date.now()}`);
          await sleep(SETTLE_MS);
          out.samples.push(
            await measureOne(
              broker,
              profilePath,
              `unfollow-${i}`,
              follower,
              { type: 'Undo', object: follow.id, to: [sender.webId] },
              datasets(FOLLOW_INDEX_START + i)
            )
          );
        }
      }
    } else {
      // Interactions by recipient 0 with a fresh public post of the sender (setup, not measured).
      await setFollowers(broker, sender, []);
      const datasets = [sender.username, actor.username];
      const actorFollowers = await collectionUri(broker, actor, 'followers');
      for (let i = 0; i < samples; i += 1) {
        const note = await post(
          broker,
          sender,
          { type: 'Create', to: [AS_PUBLIC], object: { type: 'Note', content: `Target ${action} ${i}` } },
          `spa-setup-note-${i}-${Date.now()}`
        );
        const noteId = typeof note.object === 'string' ? note.object : note.object?.id;
        await sleep(SETTLE_MS);
        let activity;
        if (action === 'like') activity = { type: 'Like', object: noteId, to: [sender.webId] };
        if (action === 'reply') {
          activity = {
            type: 'Create',
            to: [AS_PUBLIC, sender.webId],
            cc: [actorFollowers],
            object: { type: 'Note', content: `Reply ${i}`, inReplyTo: noteId }
          };
        }
        if (action === 'boost')
          activity = { type: 'Announce', object: noteId, to: [AS_PUBLIC], cc: [sender.webId, actorFollowers] };
        const mention = { type: 'Mention', href: sender.webId, name: `@${sender.username}` };
        // A quote post (FEP-044f `quote`), public, telling the quoted author.
        const quoteNote = n => ({
          type: 'Create',
          to: [AS_PUBLIC],
          cc: [sender.webId, actorFollowers],
          object: { type: 'Note', content: `Quote ${n}`, [`${FEP044F}quote`]: noteId, tag: [mention] }
        });
        if (action === 'quote') activity = quoteNote(i);
        if (action === 'quote-request') {
          // Setup (not measured): the quote post the request is for. Measured: the request and its answer (stamp, Accept).
          const quote = await post(broker, actor, quoteNote(i), `spa-setup-quote-${i}-${Date.now()}`);
          await sleep(SETTLE_MS);
          const quoteId = typeof quote.object === 'string' ? quote.object : quote.object?.id;
          activity = { type: `${FEP044F}QuoteRequest`, object: noteId, instrument: quoteId, to: [sender.webId] };
        }
        if (action === 'mention') {
          activity = {
            type: 'Create',
            to: [AS_PUBLIC],
            cc: [sender.webId, actorFollowers],
            object: { type: 'Note', content: `@${sender.username} mention ${i}`, tag: [mention] }
          };
        }
        if (action === 'dm') {
          // A direct message: addressed to the one person mentioned, nobody else (Mastodon's and Bonfire's shape).
          activity = {
            type: 'Create',
            to: [sender.webId],
            object: { type: 'Note', content: `@${sender.username} direct ${i}`, to: [sender.webId], tag: [mention] }
          };
        }
        if (action === 'unlike') {
          const like = await post(
            broker,
            actor,
            { type: 'Like', object: noteId, to: [sender.webId] },
            `spa-setup-like-${i}-${Date.now()}`
          );
          await sleep(SETTLE_MS);
          activity = { type: 'Undo', object: like.id, to: [sender.webId] };
        }
        out.samples.push(await measureOne(broker, profilePath, `${action}-${i}`, actor, activity, datasets));
        if (action === 'reply' && i === samples - 1) out.threadCheck = await threadCheck(broker, sender, noteId);
      }
    }
  } finally {
    await broker.stop();
  }
  fs.mkdirSync(path.dirname(resultPath), { recursive: true });
  fs.writeFileSync(resultPath, `${JSON.stringify(out, null, 2)}\n`);
  const med = key => {
    const values = out.samples.map(s => s[key]).sort((a, b) => a - b);
    return values[Math.floor(values.length / 2)];
  };
  process.stdout.write(
    `[store-writes] ${action}: writes ${med('writes')}, reads ${med('reads')}, triplestore calls ${med('triplestoreCalls')}, ` +
      `elapsed ${med('elapsedMs')} ms (medians of ${out.samples.length})\n`
  );
}

if (require.main === module) {
  const [manifestPath, action, samples, profilePath, resultPath] = process.argv.slice(2);
  run({
    manifestPath: path.resolve(manifestPath),
    action,
    samples: positiveInteger(samples, 5, 'samples'),
    profilePath: path.resolve(profilePath),
    resultPath: path.resolve(resultPath),
    transporterUrl: process.env.SEMAPPS_REDIS_TRANSPORTER_URL || 'redis://redis:6379/12'
  }).catch(error => {
    console.error(`[store-writes] ${error.stack || error.message}`);
    process.exit(1);
  });
}

module.exports = { ACTIONS, summarise };
