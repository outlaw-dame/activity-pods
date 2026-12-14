#!/usr/bin/env node
/*
 * Light, steady traffic for invitation-only hosted staging, so the triplestore mirror (the move from Fuseki to
 * Oxigraph, phase 3) has writes to mirror and reads to compare, and the open-Pod limit can be sized.
 *
 *   node scripts/staging/light-traffic.mjs signup   # once: create the test accounts (needs INVITATION_CODE)
 *   node scripts/staging/light-traffic.mjs run      # each run: one small round of posts, likes and reads
 *   node scripts/staging/light-traffic.mjs hold     # maintenance: no requests, no credential access
 *
 * Environment:
 *   STAGING_BASE_URL       the provider, e.g. https://pod-backend-staging-ab77a5f7.up.railway.app (https only)
 *   STAGING_TRAFFIC_SEED   secret; each account's password is derived from it, so only this one value is stored
 *   STAGING_TRAFFIC_USERS  comma-separated usernames (default oxload1..oxload5)
 *   INVITATION_CODE        signup only: one invitation with at least as many uses as there are accounts
 *
 * A round per account: log in, post one public note that mentions the next account, like that account's latest
 * note, then read its own inbox and outbox and the next account's outbox and profile. Five accounts make about
 * 5 notes, 5 likes and 25 reads a round. It prints counts and HTTP statuses only: never a token, password,
 * invitation code or note text. Exit status: 0 when every account's round went through, 1 otherwise, 2 on a
 * usage error.
 */
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

export const DEFAULT_USERS = ['oxload1', 'oxload2', 'oxload3', 'oxload4', 'oxload5'];
const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const TIMEOUT_MS = 90_000;

export function derivePassword(seed, username) {
  if (typeof seed !== 'string' || seed.length < 32) throw new Error('STAGING_TRAFFIC_SEED must be at least 32 characters');
  const mac = crypto.createHmac('sha256', seed).update(`staging-light-traffic:${username}`).digest('base64url');
  // Upper, lower, digit and symbol, whatever the policy asks for.
  return `Ox9!${mac.slice(0, 28)}`;
}

export function readConfig(env = process.env) {
  const base = String(env.STAGING_BASE_URL || '').replace(/\/+$/u, '');
  let url;
  try { url = new URL(base); } catch { throw new Error('STAGING_BASE_URL must be an https URL'); }
  if (url.protocol !== 'https:' || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('STAGING_BASE_URL must be an https origin with no path');
  }
  const users = (env.STAGING_TRAFFIC_USERS ? env.STAGING_TRAFFIC_USERS.split(',') : DEFAULT_USERS)
    .map(u => u.trim()).filter(Boolean);
  if (users.length < 2 || users.length > 20 || users.some(u => !/^[a-z][a-z0-9]{2,29}$/u.test(u))) {
    throw new Error('STAGING_TRAFFIC_USERS must list 2 to 20 lowercase usernames');
  }
  if (new Set(users).size !== users.length) throw new Error('STAGING_TRAFFIC_USERS has a duplicate');
  derivePassword(env.STAGING_TRAFFIC_SEED, users[0]);
  return { base: url.origin, users, seed: env.STAGING_TRAFFIC_SEED };
}

async function call(fetchImpl, url, { method = 'GET', body, token, accept = 'application/ld+json' } = {}) {
  const response = await fetchImpl(url, {
    method,
    redirect: 'manual',
    headers: {
      accept,
      ...(body ? { 'content-type': method === 'POST' && url.endsWith('/outbox') ? 'application/ld+json' : 'application/json' } : {}),
      ...(token ? { authorization: `Bearer ${token}` } : {})
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(TIMEOUT_MS)
  });
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  return { status: response.status, ok: response.ok, data, location: response.headers.get('location') };
}

export async function signup(config, invitationCode, { fetchImpl = fetch, log = console.log } = {}) {
  if (!invitationCode) throw new Error('INVITATION_CODE is required for signup');
  let failures = 0;
  for (const username of config.users) {
    const result = await call(fetchImpl, `${config.base}/auth/signup`, {
      method: 'POST',
      accept: 'application/json',
      body: { username, email: `${username}@example.invalid`, password: derivePassword(config.seed, username), invitationCode }
    });
    const taken = result.status === 422 || result.status === 409;
    log(`signup ${username}: HTTP ${result.status}${taken ? ' (exists or not allowed)' : ''}`);
    if (!result.ok) failures += 1;
  }
  return failures;
}

function actorUrl(config, username) {
  return `${config.base}/${username}`;
}

function firstItemId(collection) {
  const page = collection?.first && typeof collection.first === 'object' ? collection.first : collection;
  const items = page?.orderedItems || page?.items || [];
  const list = Array.isArray(items) ? items : [items];
  for (const item of list) {
    const activity = typeof item === 'object' ? item : null;
    const object = activity?.object;
    const types = Array.isArray(activity?.type) ? activity.type : [activity?.type];
    if (!types.includes('Create') || !object) continue;
    if (typeof object === 'string') return object;
    // The paged outbox embeds the Note without its id; SemApps gives it as "current" there.
    const id = object.id || object.current;
    if (typeof id === 'string') return id;
  }
  return null;
}

export async function round(config, { fetchImpl = fetch, log = console.log, now = () => new Date() } = {}) {
  const tally = { posts: 0, likes: 0, reads: 0, failed: 0 };
  const failed = (what, status) => { tally.failed += 1; log(`${what}: HTTP ${status}`); };
  for (let i = 0; i < config.users.length; i += 1) {
    const username = config.users[i];
    const peer = config.users[(i + 1) % config.users.length];
    const me = actorUrl(config, username);
    const them = actorUrl(config, peer);
    const login = await call(fetchImpl, `${config.base}/auth/login`, {
      method: 'POST', accept: 'application/json', body: { username, password: derivePassword(config.seed, username) }
    });
    const token = login.data?.token;
    if (!login.ok || !token) { failed(`login ${username}`, login.status); continue; }

    const note = await call(fetchImpl, `${me}/outbox`, {
      method: 'POST', token, body: {
        '@context': 'https://www.w3.org/ns/activitystreams',
        type: 'Note',
        attributedTo: me,
        content: `Hourly staging check ${now().toISOString()}`,
        to: [AS_PUBLIC, them],
        cc: [`${me}/followers`],
        tag: [{ type: 'Mention', href: them }]
      }
    });
    if (note.ok) tally.posts += 1; else failed(`post ${username}`, note.status);

    const peerOutbox = await call(fetchImpl, `${them}/outbox`, { token });
    if (peerOutbox.ok) tally.reads += 1; else failed(`read ${peer} outbox`, peerOutbox.status);
    let target = peerOutbox.ok ? firstItemId(peerOutbox.data) : null;
    // ActivityPods pages its outbox: the collection names its first page by URL. Read that page too.
    const first = peerOutbox.ok ? peerOutbox.data?.first : null;
    const firstPage = typeof first === 'string' ? first : (first && typeof first === 'object' ? first.id : null);
    if (!target && typeof firstPage === 'string' && firstPage.startsWith(`${config.base}/`)) {
      const page = await call(fetchImpl, firstPage, { token });
      if (page.ok) { tally.reads += 1; target = firstItemId(page.data); } else failed(`read ${peer} outbox page`, page.status);
    }
    if (!target && peerOutbox.ok) {
      // Shape only (keys and types), so a miss can be diagnosed from the log without any content.
      const shape = Object.keys(peerOutbox.data || {}).map(k => `${k}:${typeof peerOutbox.data[k]}`).join(',');
      log(`no post to like in ${peer} outbox (${shape})`);
    }
    if (target && !target.startsWith(`${config.base}/`)) {
      let where = 'not a URL';
      try { where = new URL(target).origin; } catch { /* keep */ }
      log(`like skipped: ${peer}'s latest post is on ${where}`);
    }
    if (target && target.startsWith(`${config.base}/`)) {
      const like = await call(fetchImpl, `${me}/outbox`, {
        method: 'POST', token, body: {
          '@context': 'https://www.w3.org/ns/activitystreams', type: 'Like', actor: me, object: target, to: [them]
        }
      });
      if (like.ok) tally.likes += 1; else failed(`like by ${username}`, like.status);
    }

    for (const [what, url] of [['inbox', `${me}/inbox`], ['outbox', `${me}/outbox`], ['profile', them]]) {
      const read = await call(fetchImpl, url, { token });
      if (read.ok) tally.reads += 1; else failed(`read ${username} ${what}`, read.status);
    }
  }
  log(`round: ${tally.posts} posts, ${tally.likes} likes, ${tally.reads} reads, ${tally.failed} failed`);
  return tally;
}

export async function main(argv = process.argv.slice(2), env = process.env, deps = {}) {
  const command = argv[0] || 'run';
  const err = deps.err || (line => process.stderr.write(`${line}\n`));
  if (command === 'hold' && argv.length <= 1) {
    (deps.log || console.log)('staging-light-traffic: MAINTENANCE HOLD; no requests attempted');
    return 0;
  }
  let config;
  try {
    if (!['run', 'signup'].includes(command) || argv.length > 1) throw new Error('Usage: light-traffic.mjs [run|signup|hold]');
    config = readConfig(env);
  } catch (error) {
    err(error.message);
    return 2;
  }
  try {
    if (command === 'signup') return (await signup(config, env.INVITATION_CODE, deps)) === 0 ? 0 : 1;
    return (await round(config, deps)).failed === 0 ? 0 : 1;
  } catch (error) {
    err(`light traffic stopped: ${error?.name || 'Error'}`);
    return 1;
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  process.exitCode = await main();
}
