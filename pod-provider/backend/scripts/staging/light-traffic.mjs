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
 *   STAGING_REMOTE_READS   optional: comma-separated https URLs of public ActivityPub profiles and outboxes on
 *                          other servers, or "off". Unset uses DEFAULT_REMOTE_READS below.
 *
 * A round per account: log in, post one public note that mentions the next account, like that account's latest
 * note, then read its own inbox and outbox and the next account's outbox and profile. Five accounts make about
 * 5 notes, 5 likes and 25 reads a round.
 *
 * Each account then reads one public profile or outbox on another server through its own Pod's proxy endpoint,
 * the way apps read remote content, so the remote-fetch shadow comparison (POD_REMOTE_FETCH=shadow) has real
 * remote reads to compare. The list is walked a few entries per round, starting where the hour puts it, so five
 * accounts make five remote reads an hour spread over several servers. A remote server being slow or down is
 * logged with its host and status but does not fail the round, because the job checks staging, not them.
 *
 * It prints counts, hosts and HTTP statuses only: never a token, password, invitation code, note text or remote
 * content. Exit status: 0 when every account's own round went through, 1 otherwise, 2 on a usage error.
 */
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

export const DEFAULT_USERS = ['oxload1', 'oxload2', 'oxload3', 'oxload4', 'oxload5'];
// Official project accounts on large, long-running servers of several kinds (Mastodon, Pixelfed). Profiles and
// outboxes, both public. Five a round, so each server sees one or two signed reads an hour, plus the sidecar's
// copy of each while shadow mode is on.
export const DEFAULT_REMOTE_READS = [
  'https://mastodon.social/users/Mastodon',
  'https://fosstodon.org/users/fosstodon',
  'https://pixelfed.social/users/pixelfed',
  'https://framapiaf.org/users/Framasoft',
  'https://mastodon.social/users/MastodonEngineering',
  'https://mastodon.social/users/Mastodon/outbox',
  'https://fosstodon.org/users/fosstodon/outbox',
  'https://pixelfed.social/users/pixelfed/outbox',
  'https://framapiaf.org/users/Framasoft/outbox',
  'https://mastodon.social/users/MastodonEngineering/outbox'
];
const MAX_REMOTE_READS = 20;
const ACTIVITY_JSON = 'application/activity+json';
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
  return { base: url.origin, users, seed: env.STAGING_TRAFFIC_SEED, remote: readRemoteReads(env.STAGING_REMOTE_READS, url.origin) };
}

export function readRemoteReads(value, base) {
  if (value === undefined || value === null || String(value).trim() === '') return [...DEFAULT_REMOTE_READS];
  if (String(value).trim().toLowerCase() === 'off') return [];
  const list = String(value).split(',').map(u => u.trim()).filter(Boolean);
  if (list.length > MAX_REMOTE_READS) throw new Error(`STAGING_REMOTE_READS lists at most ${MAX_REMOTE_READS} URLs`);
  for (const entry of list) {
    let url;
    try { url = new URL(entry); } catch { throw new Error('STAGING_REMOTE_READS must list https URLs'); }
    if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.href !== entry) {
      throw new Error('STAGING_REMOTE_READS must list plain https URLs, written in full, with no credentials or fragment');
    }
    if (url.origin === base) throw new Error('STAGING_REMOTE_READS must point at other servers, not staging itself');
    // Public servers only: the Pod's proxy would otherwise sign reads of private-network or internal addresses.
    if (!isPublicHostname(url.hostname)) throw new Error('STAGING_REMOTE_READS must name public hosts, not IP addresses or internal names');
  }
  if (new Set(list).size !== list.length) throw new Error('STAGING_REMOTE_READS has a duplicate');
  return list;
}

function isPublicHostname(hostname) {
  const host = hostname.toLowerCase();
  if (host.startsWith('[') || /^[0-9.]+$/u.test(host) || !host.includes('.')) return false;
  return !/(^|\.)(localhost|local|internal|localdomain|home\.arpa|invalid|test|example)$/u.test(host);
}

// Which remote URL an account reads this round: consecutive entries, starting where the hour puts it, so the
// whole list is covered over a few hours and no server gets every read of a round.
export function remoteReadFor(remote, users, index, now) {
  if (!remote.length) return null;
  const hour = Math.floor(now.getTime() / 3_600_000);
  return remote[(hour * users + index) % remote.length];
}

const hostOf = value => {
  try { return new URL(value).host; } catch { return 'unknown host'; }
};

async function call(fetchImpl, url, { method = 'GET', body, form, token, accept = 'application/ld+json' } = {}) {
  const response = await fetchImpl(url, {
    method,
    redirect: 'manual',
    headers: {
      accept,
      // A form sets its own multipart content type, with the boundary.
      ...(body && !form ? { 'content-type': method === 'POST' && url.endsWith('/outbox') ? 'application/ld+json' : 'application/json' } : {}),
      ...(token ? { authorization: `Bearer ${token}` } : {})
    },
    body: form || (body ? JSON.stringify(body) : undefined),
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
  const tally = { posts: 0, likes: 0, reads: 0, failed: 0, remoteReads: 0, remoteFailed: 0 };
  const startedAt = now();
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
        // Addressed as Mastodon addresses a public post: the public address in `to`, followers and the
        // mentioned account in `cc`. A mention in `to` reads as a direct message to the Pod, which emails it.
        to: [AS_PUBLIC],
        cc: [`${me}/followers`, them],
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

    const remote = remoteReadFor(config.remote, config.users.length, i, startedAt);
    if (remote) {
      // The proxy endpoint SemApps gives each Pod (as:proxyUrl): the Pod signs the read as this account and, in
      // shadow mode, the same read also goes through the sidecar and any difference is logged by the backend.
      const form = new FormData();
      form.set('id', remote);
      form.set('method', 'GET');
      form.set('headers', JSON.stringify({ accept: ACTIVITY_JSON }));
      let status = 'error';
      try {
        const read = await call(fetchImpl, `${me}/proxy`, { method: 'POST', token, form, accept: ACTIVITY_JSON });
        status = read.status;
        if (read.ok) tally.remoteReads += 1; else tally.remoteFailed += 1;
      } catch (error) {
        status = error?.name || 'error';
        tally.remoteFailed += 1;
      }
      log(`remote read ${hostOf(remote)}: ${typeof status === 'number' ? `HTTP ${status}` : status}`);
    }
  }
  log(`round: ${tally.posts} posts, ${tally.likes} likes, ${tally.reads} reads, ${tally.failed} failed; ` +
    `${tally.remoteReads} remote reads, ${tally.remoteFailed} remote not read`);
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
