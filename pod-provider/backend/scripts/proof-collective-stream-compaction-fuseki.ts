'use strict';
/**
 * Disposable localhost Fuseki proof for G2 streamed index compaction.
 * No public routes, external actors, recipient HTTP, production credentials
 * or index publication of the newly staged revision.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');
const rdf = require('../utils/collective-membership-rdf.mts');
const index = require('../utils/collective-membership-page-index.mts');
const {
  readCompactionBaseQuery,
  decodeCompactionBase,
  stageCompactedMembership,
  verifyStagedCompactionManifest
} = require('../utils/collective-membership-stream-compactor.mts');
if (process.env.G2_BENCH_DISPOSABLE !== 'confirmed') throw Error('Disposable fixture required');
const host = process.env.FUSEKI_URL;
if (!host || !/^http:\/\/(?:localhost|127\.0\.0\.1):[0-9]+\/?$/u.test(host)) {
  throw Error('Refusing non-local TDB2 target');
}
const groupId = 'cg_' + 'a'.repeat(32);
const owner = 'https://paper-test.example/users/owner';
const app = 'https://paper-test.example/app';
const ns = 'http://activitypods.org/ns/core#';
const g = rdf.groupSubject(groupId);
const origin = host.replace(/\/+$/u, '') + '/settings';
const basic = Buffer.from((process.env.FUSEKI_USER || 'admin') + ':' + (process.env.FUSEKI_PASSWORD || '')).toString(
  'base64'
);
type Binding = Record<string, { value: string }>;
async function send(kind: 'query', statement: string): Promise<Binding[]>;
async function send(kind: 'update', statement: string): Promise<null>;
async function send(kind: 'query' | 'update', statement: string) {
  const res = await fetch(origin + '/' + kind, {
    method: 'POST',
    headers: {
      Authorization: 'Basic ' + basic,
      'content-type': 'application/sparql-' + kind,
      accept: 'application/sparql-results+json'
    },
    body: statement,
    signal: AbortSignal.timeout(60000)
  });
  if (!res.ok) throw Error('TDB2 ' + kind + ' rejected ' + res.status + ' ' + (await res.text()).slice(0, 200));
  return kind === 'query' ? ((await res.json()) as { results: { bindings: Binding[] } }).results.bindings : null;
}
function actor(n: number) {
  return 'https://federated.example/users/u' + String(n).padStart(6, '0');
}
async function main() {
  const before = await send('query', 'SELECT ?s WHERE { ?s ?p ?o } LIMIT 1');
  assert.equal(before.length, 0, 'Settings dataset must be disposable and EMPTY');
  const account = '<urn:apods:compaction-test-owner>';
  const consent = rdf.consentSubject(owner, app);
  await send(
    'update',
    'INSERT DATA { ' +
      account +
      ' a <http://semapps.org/ns/core#AuthAccount> ; ' +
      '<http://semapps.org/ns/core#webId> ' +
      JSON.stringify(owner) +
      ' . ' +
      consent +
      ' <' +
      ns +
      'collectiveConsentStatus> "stable" ; ' +
      '<' +
      ns +
      'collectiveConsentRevision> "1" . ' +
      g +
      ' a <' +
      ns +
      'CollectiveReservationV1> ; ' +
      '<' +
      ns +
      'collectiveOwner> ' +
      JSON.stringify(owner) +
      ' ; ' +
      '<' +
      ns +
      'collectiveApp> ' +
      JSON.stringify(app) +
      ' . }'
  );
  await send('update', rdf.initializeQuery({ groupId, owner, app, consentRevision: 1 }));
  const members = [{ actorUri: owner, role: 'owner' }];
  for (let i = 0; i < 300; i++) members.push({ actorUri: actor(i), role: 'member' });
  members.sort((a, b) => (a.actorUri < b.actorUri ? -1 : 1));
  let cursor: string | null = null,
    offset = 0,
    initialPages = 0;
  while (offset < members.length) {
    const p: import('../utils/collective-membership-page-index.mts').PackedPage = index.packPage({
      groupId,
      revision: 1,
      cursor,
      members: members.slice(offset, offset + 101),
      sourceHasMore: offset + 101 < members.length
    });
    await send('update', index.stagePageQuery(p.page));
    offset += p.consumedCount;
    cursor = p.page.nextCursor;
    initialPages++;
  }
  await send('update', index.publishQuery({ groupId, owner, app, revision: 1 }));
  assert.equal(
    (
      await send(
        'query',
        index.readPageQuery({
          groupId,
          owner,
          app,
          revision: 1,
          cursor: null
        })
      )
    ).length,
    1
  );
  await send(
    'update',
    rdf.mutateQuery({
      groupId,
      owner,
      app,
      member: actor(42),
      role: 'moderator',
      status: 'active',
      expectedEpoch: 1,
      receipt: crypto.randomUUID(),
      indexDelta: true,
      consentRevision: 1
    })
  );
  assert.equal(
    (
      await send(
        'query',
        index.readPageQuery({
          groupId,
          owner,
          app,
          revision: 1,
          cursor: null
        })
      )
    ).length,
    0
  );
  let reads = 0,
    stageCalls = 0;
  const started = performance.now();
  const manifest = await stageCompactedMembership({
    groupId,
    owner,
    expectedBaseCount: members.length,
    deltaSnapshot: {
      groupId,
      baseRevision: 1,
      membershipRevision: 2,
      deltaCount: 1,
      changes: [{ actorUri: actor(42), kind: 'upsert', role: 'moderator' }]
    },
    async readBasePage({ cursor }: { cursor: string | null }) {
      reads++;
      const rows = await send(
        'query',
        readCompactionBaseQuery({
          groupId,
          owner,
          app,
          baseRevision: 1,
          membershipRevision: 2,
          cursor
        })
      );
      return decodeCompactionBase(rows, { groupId, baseRevision: 1, membershipRevision: 2, cursor });
    },
    async stagePages(pages: unknown[]) {
      stageCalls++;
      for (const page of pages) await send('update', index.stagePageQuery(page));
    }
  });
  const verify = await verifyStagedCompactionManifest({
    manifest,
    owner,
    async readPersistedPage({ cursor }: { cursor: string | null }) {
      const s = index.pageSubject(groupId, 2, cursor);
      const rows = await send(
        'query',
        'PREFIX apods: <' +
          ns +
          '> ' +
          'SELECT ?pageJson ?pageDigest WHERE { ' +
          s +
          ' apods:collectiveIndexPageJson ?pageJson ; ' +
          'apods:collectiveIndexPageDigest ?pageDigest . } LIMIT 2'
      );
      assert(rows.length <= 1, 'Multiple conflicting stored page representations');
      return rows.length
        ? {
            json: rows[0]!.pageJson!.value,
            digest: rows[0]!.pageDigest!.value
          }
        : null;
    }
  });
  assert.equal(verify.verifiedMembers, 301);
  assert.equal(reads, initialPages, 'Base read should be once per page, not per recipient');
  assert.equal(manifest.memberCount, 301);
  // Staged revision must stay private until an authorized, atomic publisher
  // verifies manifest, delta, lease and live Group epoch together.
  assert.equal(
    (
      await send(
        'query',
        index.readPageQuery({
          groupId,
          owner,
          app,
          revision: 2,
          cursor: null
        })
      )
    ).length,
    0
  );
  // Revoking current SAI immediately suppresses even trusted compaction reads.
  await send(
    'update',
    'PREFIX apods: <' +
      ns +
      '> DELETE DATA { ' +
      consent +
      ' apods:collectiveConsentStatus "stable" . }; ' +
      'INSERT DATA { ' +
      consent +
      ' apods:collectiveConsentStatus "blocked" . }'
  );
  assert.equal(
    (
      await send(
        'query',
        readCompactionBaseQuery({
          groupId,
          owner,
          app,
          baseRevision: 1,
          membershipRevision: 2,
          cursor: null
        })
      )
    ).length,
    0
  );
  console.log(
    JSON.stringify({
      proof: 'g2-streaming-compaction-tdb2',
      ok: true,
      baselineMembers: 301,
      initialPages,
      baseReadQueries: reads,
      stagingCalls: stageCalls,
      manifestPages: manifest.pageCount,
      verifiedMembers: verify.verifiedMembers,
      buildVerifyMs: Number((performance.now() - started).toFixed(2)),
      published: false,
      remoteDelivery: false
    })
  );
}
main().catch(error => {
  console.error('G2_STREAM_COMPACTION_PROOF_FAILED ' + error.message);
  process.exitCode = 1;
});
