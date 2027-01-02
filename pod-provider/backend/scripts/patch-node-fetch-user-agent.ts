'use strict';

// SemApps 1.3.6 makes every remote fetch (actors, keys, deliveries, remote resources) with node-fetch 2, not
// Node's own fetch, and node-fetch names itself "node-fetch/1.0 (+https://github.com/bitinn/node-fetch)" when
// the caller sets no User-Agent. Front doors that block scripted clients refuse that name: flipboard.social
// answered 403 to every fetch of a sender's key, signed or not, so none of its deliveries could be checked.
//
// With this patch node-fetch sends the name utils/outbound-user-agent.mts resolves for the Pod provider
// ("ActivityPods/<version> (+<provider origin>/)", the way Mastodon names itself) whenever the caller set none.
// ACTIVITYPODS_OUTBOUND_USER_AGENT=off leaves node-fetch's own name in place.

import type { SemappsDistPatch } from './lib/semapps-dist-patch-types.ts';

const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');
const { countOccurrences, writeIfChanged } = require('./lib/semapps-dist-patch.ts') as SemappsDistPatch;

const LABEL = '[APDM]';
const PACKAGE = 'node-fetch';
const VERSION = '2.7.0';
const MARKER = 'APDM_OUTBOUND_USER_AGENT_V1';
const VALUE_KEY = 'activitypods.outboundUserAgent.value';
const FILES = ['lib/index.js', 'lib/index.mjs', 'lib/index.es.js'];
// The SemApps packages that import node-fetch; each may resolve its own copy.
const CONSUMERS = ['@semapps/activitypub', '@semapps/crypto', '@semapps/ldp', '@semapps/ontologies', '@semapps/solid'];

const DEFAULT_LINE = `headers.set('User-Agent', 'node-fetch/1.0 (+https://github.com/bitinn/node-fetch)');`;
const PATCHED_LINE = `headers.set('User-Agent', globalThis[Symbol.for('${VALUE_KEY}')] || 'node-fetch/1.0 (+https://github.com/bitinn/node-fetch)'); // ${MARKER}`;

function patchSource(source: string, label = 'node-fetch'): { source: string; changed: boolean } {
  if (source.includes(MARKER)) {
    if (countOccurrences(source, MARKER) !== 1 || !source.includes(PATCHED_LINE)) {
      throw new Error(`${LABEL} ${label} has drifted from the ${MARKER} patch`);
    }
    return { source, changed: false };
  }
  if (countOccurrences(source, DEFAULT_LINE) !== 1) {
    throw new Error(`${LABEL} ${label} does not match node-fetch ${VERSION}; refusing to patch`);
  }
  return { source: source.replace(DEFAULT_LINE, PATCHED_LINE), changed: true };
}

function locateCopies(): string[] {
  const roots = new Set<string>();
  for (const consumer of CONSUMERS) {
    let from: string;
    try {
      from = path.dirname(require.resolve(`${consumer}/package.json`));
    } catch {
      continue;
    }
    try {
      roots.add(path.dirname(require.resolve(`${PACKAGE}/package.json`, { paths: [from] })));
    } catch {
      // this consumer has no node-fetch to patch
    }
  }
  return [...roots];
}

function applyPatch(): { file: string; changed: boolean }[] {
  const results: { file: string; changed: boolean }[] = [];
  for (const root of locateCopies()) {
    const manifest: { version?: string } = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
    if (manifest.version !== VERSION) {
      throw new Error(
        `${LABEL} Refusing to patch ${PACKAGE}@${manifest.version} at ${root}; expected exactly ${VERSION}`
      );
    }
    for (const relative of FILES) {
      const file = path.join(root, relative);
      if (!fs.existsSync(file)) continue;
      const original = fs.readFileSync(file, 'utf8');
      const result = patchSource(original, `${PACKAGE}/${relative}`);
      writeIfChanged(file, original, result.source);
      results.push({ file, changed: result.changed });
    }
  }
  if (results.length === 0) throw new Error(`${LABEL} found no ${PACKAGE} copy used by SemApps to patch`);
  const changed = results.some(r => r.changed);
  process.stdout.write(
    `${LABEL} ${changed ? 'patched' : 'verified'} node-fetch names the Pod provider on outbound fetches (${results.length} files; ACTIVITYPODS_OUTBOUND_USER_AGENT=off opts out)\n`
  );
  return results;
}

if (require.main === module) applyPatch();

module.exports = {
  PACKAGE,
  VERSION,
  MARKER,
  VALUE_KEY,
  DEFAULT_LINE,
  PATCHED_LINE,
  patchSource,
  locateCopies,
  applyPatch
};
