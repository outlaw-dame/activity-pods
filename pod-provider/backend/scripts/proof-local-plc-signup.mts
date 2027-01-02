/** Local reference PLC + signed PostgreSQL repository acceptance. The
 * shared fixture calls the real provider signing handlers and pinned upstream
 * directory. Private key custody and successful signup are NOT certified.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { createSignedRepoProofStore } from '../candidates/atproto-signed-repo-proof/store.mjs';
import { makeTid } from '../candidates/atproto-signed-repo-proof/genesis.mjs';
import {
  openReferencePlcFixture,
  buildReferenceProviderIdentity,
  referenceRevision
} from '../candidates/atproto-signed-repo-proof/reference-plc-signing-fixture.mjs';
// The store is untyped JavaScript; this is the part of its API the proof uses.
interface RepoHead {
  verified: boolean;
  did: string;
  commitCid: string;
}
interface ProofStore {
  bootstrap(input: {
    accountId: string;
    did: string;
    rev: string;
    publicKeyPem: string;
    signer: (bytes: Buffer) => Promise<Buffer>;
  }): Promise<RepoHead>;
  verify(input: { accountId: string; did: string; publicKeyPem: string }): Promise<RepoHead>;
}
type CreateProofStore = (options: { pool: unknown; fixtureOnly: boolean }) => ProofStore;
const require = createRequire(import.meta.url);
const { Pool } = require('pg');
let runtime, repoPool;
try {
  runtime = await openReferencePlcFixture();
  const accountId = 'https://provider.paper.example.org/proof-' + crypto.randomUUID();
  const identity = await buildReferenceProviderIdentity({
    accountId,
    handle: 'local-plc-proof.paper.example.org',
    pdsEndpoint: 'https://provider.paper.example.org'
  });
  const { operation } = identity;
  const invalid = { ...operation.signedOp, sig: Buffer.alloc(64).toString('base64url') };
  assert.equal((await identity.submit(runtime, invalid)).kind, 'failed');
  assert.deepEqual(await identity.submit(runtime), { kind: 'confirmed' });
  assert.deepEqual(await identity.submit(runtime), { kind: 'confirmed' });
  assert.equal((await runtime.db.opsForDid(operation.did)).length, 1);
  const evidence = await identity.read(runtime);
  repoPool = new Pool({
    connectionString: runtime.databaseUrl,
    max: 2,
    connectionTimeoutMillis: 3000,
    query_timeout: 10000
  });
  const installed = await repoPool.query("SELECT to_regnamespace('paper_atproto_repo_proof') AS installed");
  if (!installed.rows[0].installed)
    await repoPool.query(
      await fs.readFile(new URL('../candidates/atproto-signed-repo-proof/schema.sql', import.meta.url), 'utf8')
    );
  const store = (createSignedRepoProofStore as CreateProofStore)({ pool: repoPool, fixtureOnly: true });
  const rev = makeTid(),
    repoInput = {
      accountId,
      did: operation.did,
      rev,
      publicKeyPem: evidence.publicKeyPem,
      signer: (bytes: Buffer) => identity.signCommit(bytes, rev)
    };
  const head = await store.bootstrap(repoInput);
  assert.equal(head.verified, true);
  assert.equal(head.did, operation.did);
  assert.equal((await store.bootstrap(repoInput)).commitCid, head.commitCid);
  await identity.assertWrongDidDenied(rev);
  await runtime.close();
  runtime = undefined;
  runtime = await openReferencePlcFixture();
  assert.deepEqual(await identity.submit(runtime), { kind: 'confirmed' });
  assert.equal((await runtime.db.opsForDid(operation.did)).length, 1);
  assert.deepEqual(await identity.read(runtime), evidence);
  const verified = await store.verify({ accountId, did: operation.did, publicKeyPem: evidence.publicKeyPem });
  assert.equal(verified.commitCid, head.commitCid);
  assert.equal(verified.verified, true);
  console.log(
    JSON.stringify({
      accepted: true,
      referenceRevision,
      invalidSignatureRejected: true,
      providerSigningHandlersVerified: true,
      signedPostgresRepositoryVerified: true,
      duplicateOperations: 0,
      directoryRestartVerified: true,
      successfulProviderSignup: false,
      productionReady: false
    })
  );
} finally {
  try {
    await runtime?.close();
  } finally {
    await repoPool?.end();
  }
}
