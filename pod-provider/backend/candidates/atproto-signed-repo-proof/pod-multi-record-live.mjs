import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { Pool } from 'pg';
import { createSignedRepoProofStore } from './store.mjs';
import { createReferenceMstWriter } from './reference-mst-writer.mjs';
import { createReferenceMstCarExporter } from './reference-mst-car-export.mjs';
import { decodeCanonical } from './signed-single-record.mjs';

const collection = 'app.bsky.feed.post';
const records = [
  { path: collection + '/3jzm3xwpf2222', text: 'First Pod record' },
  { path: collection + '/3jzm3xwpf2223', text: 'Second Pod record' }
];

export async function exercisePodMultiRecord({ accountId, did, blocks, otherBlocks, evidence }) {
  const dsn = process.env.ATPROTO_POD_MULTI_RECORD_DSN;
  const referenceEntry = process.env.ATPROTO_REFERENCE_REPO_ENTRY;
  if (process.env.NODE_ENV === 'production' ||
      process.env.ATPROTO_REPO_PROOF_DISPOSABLE !== 'confirmed' ||
      dsn !== 'postgres://paper_probe:probe_local_only@127.0.0.1:5548/paper_pod_repo_roundtrip' ||
      !referenceEntry?.startsWith('/')) {
    throw Error('Multi-record Pod integration requires the disposable CI PostgreSQL database');
  }
  const reference = await import(pathToFileURL(referenceEntry).href);
  const pool = new Pool({ connectionString: dsn, connectionTimeoutMillis: 3000, max: 4 });
  const authorize = async scope => scope.accountId === accountId && scope.did === did;
  const writer = createReferenceMstWriter({
    pool, reference, authorize, fixtureOnly: true,
    openRepositoryBlocks: async scope => {
      assert.deepEqual(scope, { accountId, did });
      return blocks;
    }
  });
  const exporter = createReferenceMstCarExporter({
    pool, reference, authorize, fixtureOnly: true, verifySignedHead: writer.verify,
    readRepositoryBlock: async scope => {
      assert.equal(scope.accountId, accountId);
      assert.equal(scope.did, did);
      return blocks.read(scope.cid);
    }
  });
  try {
    let expected = evidence;
    if (!expected) {
      for (const file of ['schema.sql', 'single-record-mutation.sql']) {
        await pool.query(await readFile(new URL(file, import.meta.url), 'utf8'));
      }
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
      const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const signer = async bytes => crypto.sign('sha256', bytes, {
        key: privateKey, dsaEncoding: 'ieee-p1363'
      });
      const genesis = createSignedRepoProofStore({ pool, fixtureOnly: true });
      let head = await genesis.bootstrap({ accountId, did, signer, publicKeyPem });
      const seed = await pool.query(
        'SELECT cid,block FROM paper_atproto_repo_proof.blocks WHERE did=$1', [did]
      );
      assert.equal(seed.rowCount, 2);
      for (const row of seed.rows) await blocks.put(row.cid, row.block);
      const markProjectionApplied = async () => {
        // Scoped fixture acknowledgement. This test covers the block contract.
        const applied = await pool.query(
          'UPDATE paper_atproto_repo_proof.rdf_projection_jobs SET ' +
          "state='applied',lease_epoch=lease_epoch+1,applied_at=clock_timestamp() " +
          "WHERE account_id=$1 AND did=$2 AND head_cid=$3 AND state='pending'",
          [accountId, did, head.commitCid]
        );
        assert.equal(applied.rowCount, 1);
      };
      await markProjectionApplied();
      for (const { path, text } of records) {
        head = await writer.write({
          accountId, did, signer, publicKeyPem, path, action: 'create',
          expectedCommitCid: head.commitCid, expectedRev: head.rev,
          record: { $type: collection, text, createdAt: '2026-12-04T00:00:00.000Z' }
        });
        await markProjectionApplied();
      }
      expected = { publicKeyPem, commitCid: head.commitCid, rootCid: head.rootCid };
    }

    assert.equal(await otherBlocks.read(expected.commitCid), null);
    const snapshot = await exporter.exportSnapshot({
      accountId, did, publicKeyPem: expected.publicKeyPem
    });
    assert.equal(snapshot.commitCid, expected.commitCid);
    assert.equal(snapshot.rootCid, expected.rootCid);
    assert.equal(snapshot.recordCount, records.length);
    const car = await reference.readCarWithRoot(snapshot.carBytes);
    assert.equal(car.root.toString(), expected.commitCid);
    const commit = reference.parseObjByDef(car.blocks.get(car.root), car.root, reference.def.commit).obj;
    assert.equal(commit.did, did);
    const mst = reference.MST.load(new reference.MemoryBlockstore(car.blocks), commit.data);
    for (const expectedRecord of records) {
      const link = await mst.get(expectedRecord.path);
      assert.equal(decodeCanonical(car.blocks.get(link)).text, expectedRecord.text);
    }
    console.log('PASS: full multi-record CAR reconstructed from Pod storage with an isolated owner');
    return expected;
  } finally {
    await pool.end();
  }
}
