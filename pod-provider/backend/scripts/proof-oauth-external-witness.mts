/**
 * DISPOSABLE proof of two physically independent PG18 failure domains:
 * canonical owner/SAI + OAuth and external append-only recovery witness.
 * WORM object readback is a test transport substitute; NO production
 * Object Lock or cloud storage is claimed by this test. Release CLOSED.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import pg from 'pg';
import Redis from 'ioredis';
import { generateKeyPair, exportJWK } from 'jose';
import { createRequire } from 'node:module';
import { createDisposableWormEpochAttestor } from '../candidates/oauth-worm-epoch-attestor.mjs';
import { createS3ComplianceReceiptArchive } from '../candidates/oauth-s3-compliance-archive.mjs';
/** A thrown value with a PostgreSQL SQLSTATE or service error code, or anything else a failed step threw. */
type CodedError = { code?: string; type?: string; stack?: string; message?: string } | null | undefined;
type RoleKind = 'issuer' | 'revoker' | 'attestor' | 'reader' | 'writer' | 'reconciler' | 'ordinary';
/** The OAuth session identity the token service signs and the witness verifies. */
interface OAuthIdentity {
  sub?: string;
  canonicalAccountId: string;
  clientId: string;
  scope: string;
  consentGrantId: string;
  oauthPgRevision: string | undefined;
  dpopJkt?: string;
}
/** What the S3 fixture reader below receives from the compliance archive. */
interface S3Input {
  ExpectedBucketOwner?: string;
  Key: string;
  Prefix: string;
  KeyMarker?: string;
}
/** Who and what an immutable head receipt is read for. */
interface ReceiptScope {
  owner: string;
  clientId: string;
  signal: AbortSignal;
}
/** The signed-intent scope the reference MST writer reserves with the witness. */
interface WitnessScope {
  accountId: string;
  did: string;
  expectedCommitCid: string;
  proposedCommitCid: string;
  operationId: string;
}
interface RepoHead {
  commitCid: string;
  rev: string;
}
// The candidates are untyped JavaScript whose options are destructured without defaults, which TypeScript
// does not type; these are the parts of their APIs the proof uses.
type CreateWormAttestor = (options: Record<string, unknown>) => {
  attestEpoch(input: { owner: string; clientId: string; revision: string; operationId: string }): Promise<boolean>;
};
type CreateComplianceArchive = (options: Record<string, unknown>) => {
  readLatestEpoch(scope: { owner: string; clientId: string }): Promise<Buffer>;
};
type CreateRepoStore = (options: Record<string, unknown>) => {
  bootstrap(input: Record<string, unknown>): Promise<RepoHead>;
};
type CreateMstWriter = (options: Record<string, unknown>) => {
  write(mutation: Record<string, unknown>): Promise<RepoHead & { verified: boolean }>;
  verify(query: Record<string, unknown>): Promise<RepoHead>;
};
type CreateCommitReconciler = (options: Record<string, unknown>) => {
  reconcileCommitted(operationId: string): Promise<boolean>;
};

const require = createRequire(import.meta.url);
const { OauthTokenService: oauthToken } = require('../services/oauth/oauth-token.service.mts');
const { createDisposableOauthWitnessReader } = require('../candidates/oauth-external-witness-reader.js');
const mainDsn = 'postgres://paper_probe:probe_local_only@127.0.0.1:5549/atproto_signed_repo_proof_test';
const witnessDsn = 'postgres://witness_probe:fixture_witness_only@127.0.0.1:5550/oauth_witness_disposable';
const redisUrl = 'redis://127.0.0.1:6398';
if (
  process.env.NODE_ENV !== 'test' ||
  process.env.PAPER_OAUTH_PG_RESTORE_DISPOSABLE !== 'confirmed' ||
  process.env.PAPER_OAUTH_EPOCH_REDIS_DISPOSABLE !== 'confirmed' ||
  process.env.PAPER_OAUTH_WITNESS_DISPOSABLE !== 'confirmed' ||
  process.env.PAPER_OAUTH_PG_EPOCH_DISPOSABLE !== 'confirmed' ||
  process.env.PAPER_OAUTH_PG_RESTORE_DSN !== mainDsn ||
  process.env.PAPER_OAUTH_WITNESS_DSN !== witnessDsn ||
  process.env.PAPER_OAUTH_EPOCH_REDIS_URL !== redisUrl
) {
  throw Error('Refusing non-disposable recovery witness fixture');
}
const { Client, Pool } = pg;
const main = new Client({ connectionString: mainDsn, connectionTimeoutMillis: 3000, query_timeout: 9000 });
const root = new Client({ connectionString: witnessDsn, connectionTimeoutMillis: 3000, query_timeout: 9000 });
const redis = new Redis(redisUrl, {
  lazyConnect: true,
  enableOfflineQueue: false,
  autoResendUnfulfilledCommands: false,
  maxRetriesPerRequest: 1,
  connectTimeout: 2500
});
const salt = crypto.randomBytes(7).toString('hex');
const owner = 'https://paper.example.org/users/witness-' + salt;
const clientId = 'https://paper-client.example.org/oauth';
const app = 'https://paper.example.org/apps/paper';
const grantUri = owner + '/data/grants/paper';
const did = 'did:plc:' + 'w'.repeat(24);
const scope = 'atproto repo:app.bsky.feed.post?action=create';
const scopeHash = crypto.createHash('sha256').update(scope).digest();
const hash = (s: string | Buffer) => crypto.createHash('sha256').update(s).digest();
const grant1 = crypto.randomBytes(24).toString('base64url');
const grant2 = crypto.randomBytes(24).toString('base64url');
const redisKey = 'paper:oauth:witness-proof:' + salt;
const consentKey = 'paper:oauth:witness:' + salt;
const roles: Record<RoleKind, string | null> = {
  issuer: 'paper_oauth_witness_issuer',
  revoker: 'paper_oauth_witness_revoker',
  attestor: 'paper_oauth_witness_attestor',
  reader: 'paper_oauth_witness_reader',
  writer: 'paper_oauth_witness_writer',
  reconciler: 'paper_oauth_witness_reconciler',
  ordinary: null
};
const clients: pg.Client[] = [],
  accounts: string[] = [];
const id = (s: string) => '"' + s.replaceAll('"', '""') + '"';
const sql = (path: string) => fs.readFile(new URL(path, import.meta.url), 'utf8');
let madeMain = false,
  madeWitness = false,
  madeRepo = false,
  error: unknown = null;
let repoPool: pg.Pool | null = null,
  primaryReaderPool: pg.Pool | null = null,
  primaryReaderName: string | null = null;
const current = (c: pg.Client, grant: string, rev: number | string | undefined) =>
  c
    .query('SELECT paper_atproto_authority.verify_oauth_generation(' + '$1,$2,$3,$4,$5,$6::bigint) AS allowed', [
      owner,
      app,
      clientId,
      grant,
      scopeHash,
      rev
    ])
    .then(r => r.rows[0].allowed);
const wverify = (c: pg.Client, grant: string, rev: number) =>
  c
    .query('SELECT paper_oauth_restore_witness.verify(' + '$1,$2,$3,$4::bigint) AS allowed', [
      owner,
      clientId,
      hash(grant),
      rev
    ])
    .then(r => r.rows[0].allowed);
async function admitted(c: pg.Client, grant: string, rev: number) {
  // This is the required two-authority AND, not an OR or cached PG result.
  const [primary, witness] = await Promise.all([current(main, grant, rev), wverify(c, grant, rev)]);
  return primary === true && witness === true;
}
async function actor(kind: RoleKind) {
  const name = 'paper_restore_' + kind + '_' + salt;
  const secret = crypto.randomBytes(18).toString('hex');
  await root.query(
    'CREATE ROLE ' +
      id(name) +
      " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '" +
      secret +
      "'"
  );
  accounts.push(name);
  if (roles[kind])
    await root.query('GRANT ' + roles[kind] + ' TO ' + id(name) + ' WITH INHERIT TRUE,SET FALSE,ADMIN FALSE');
  const dsn = new URL(witnessDsn);
  dsn.username = name;
  dsn.password = secret;
  const c = new Client({ connectionString: dsn.toString(), connectionTimeoutMillis: 3000, query_timeout: 9000 });
  await c.connect();
  clients.push(c);
  assert.equal((await c.query('SELECT current_user AS u')).rows[0].u, name);
  if (kind === 'ordinary') {
    // The ordinary login has NO schema USAGE. PostgreSQL deliberately
    // refuses a name-resolving privilege query, before table lookup.
    const schema = (
      await c.query('SELECT has_schema_privilege(current_user,' + "'paper_oauth_restore_witness','USAGE') AS allowed")
    ).rows[0];
    assert.equal(schema.allowed, false);
  } else {
    const role = (
      await c.query(
        'SELECT pg_catalog.has_table_privilege(current_user,' +
          "'paper_oauth_restore_witness.current_epochs','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') AS tables," +
          'pg_catalog.has_table_privilege(current_user,' +
          "'paper_oauth_restore_witness.events','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') AS events," +
          "pg_catalog.pg_has_role(current_user,'paper_oauth_witness_issuer','SET') AS can_set"
      )
    ).rows[0];
    assert.equal(role.tables, false);
    assert.equal(role.events, false);
    assert.equal(role.can_set, false);
    const intentRights = (
      await c.query(
        'SELECT pg_catalog.has_table_privilege(current_user,' +
          "'paper_oauth_restore_witness.signed_write_intents'," +
          "'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') AS direct"
      )
    ).rows[0];
    assert.equal(intentRights.direct, false);
  }
  await assert.rejects(
    c.query('SELECT * FROM paper_oauth_restore_witness.current_epochs'),
    (e: CodedError) => e?.code === '42501'
  );
  return c;
}
async function transition(c: pg.Client, kind: 'active' | 'blocked', grant: string, expected: number, op: string) {
  const fn = kind === 'active' ? 'issue' : 'block';
  const r = await c.query('SELECT paper_oauth_restore_witness.' + fn + '($1,$2,$3,$4::bigint,$5::uuid) AS rev', [
    owner,
    clientId,
    hash(grant),
    expected,
    op
  ]);
  return String(r.rows[0].rev);
}
async function seal(c: pg.Client, op: string, revision: number | string, eventHash: Buffer) {
  const result = await c.query(
    'SELECT paper_oauth_restore_witness.seal(' + '$1,$2,$3::bigint,$4::uuid,$5::bytea) AS ok',
    [owner, clientId, revision, op, eventHash]
  );
  return result.rows[0].ok;
}
async function receipt(c: pg.Client, op: string, revision: number | string) {
  const r = await c.query(
    'SELECT paper_oauth_restore_witness.get_unsealed_receipt(' + '$1,$2,$3::bigint,$4::uuid) AS digest',
    [owner, clientId, revision, op]
  );
  assert.equal(r.rowCount, 1);
  return r.rows[0].digest;
}
async function mainTest() {
  await main.connect();
  await root.connect();
  await redis.connect();
  assert.equal(await redis.ping(), 'PONG');
  assert.match(await redis.info('server'), /(?:valkey_version:9\.|redis_version:8\.2\.)/u);
  const primaryId = (await main.query('SELECT system_identifier::text AS id FROM pg_control_system()')).rows[0].id;
  const witnessId = (await root.query('SELECT system_identifier::text AS id FROM pg_control_system()')).rows[0].id;
  assert.notEqual(primaryId, witnessId, 'Witness MUST be a different PostgreSQL cluster');
  assert.equal((await main.query("SELECT to_regnamespace('paper_atproto_authority') AS ns")).rows[0].ns, null);
  assert.equal((await root.query("SELECT to_regnamespace('paper_oauth_restore_witness') AS ns")).rows[0].ns, null);
  await main.query(await sql('../sql/paper-atproto-canonical-authority-v1.sql'));
  madeMain = true;
  await main.query(await sql('../sql/paper-atproto-canonical-authority-v2-owner-consent.sql'));
  await main.query(await sql('../sql/paper-atproto-canonical-authority-v4-oauth-generations.sql'));
  await main.query(await sql('../sql/paper-atproto-canonical-authority-v5-oauth-current.sql'));
  await root.query(await sql('../sql/paper-oauth-external-restore-witness-v1.sql'));
  madeWitness = true;
  await root.query(await sql('../sql/paper-oauth-external-restore-witness-v2-writer-intents.sql'));
  await root.query(await sql('../sql/paper-oauth-external-restore-witness-v3-bound-commit-intents.sql'));
  await root.query(await sql('../sql/paper-oauth-external-restore-witness-v4-commit-only-reconciliation.sql'));
  await root.query(await sql('../sql/paper-oauth-external-restore-witness-v5-immutable-signed-intent-receipts.sql'));
  await root.query(await sql('../sql/paper-oauth-external-restore-witness-v6-immutable-highwater-read.sql'));

  assert.equal(
    (
      await root.query(
        "SELECT to_regprocedure('paper_oauth_restore_witness.reserve_signed_write(text,text,bytea,bigint,uuid,text)') AS old"
      )
    ).rows[0].old,
    null,
    'Legacy unbound writer function must no longer exist'
  );
  // pg@9 no longer guarantees queued concurrent query() calls on one
  // connection; create each independently authenticated role serially.
  const issuer = await actor('issuer');
  const revoker = await actor('revoker');
  const attestor = await actor('attestor');
  const reader = await actor('reader');
  const writer = await actor('writer');
  const reconciler = await actor('reconciler');
  const ordinary = await actor('ordinary');
  await assert.rejects(
    ordinary.query('SELECT paper_oauth_restore_witness.verify($1,$2,$3,$4)', [owner, clientId, hash(grant1), 1]),
    (e: CodedError) => e?.code === '42501'
  );
  await assert.rejects(
    issuer.query('SELECT paper_oauth_restore_witness.block($1,$2,$3,$4,$5)', [
      owner,
      clientId,
      hash(grant1),
      1,
      crypto.randomUUID()
    ]),
    (e: CodedError) => e?.code === '42501'
  );
  await assert.rejects(
    revoker.query('SELECT paper_oauth_restore_witness.issue($1,$2,$3,$4,$5)', [
      owner,
      clientId,
      hash(grant1),
      0,
      crypto.randomUUID()
    ]),
    (e: CodedError) => e?.code === '42501'
  );
  await assert.rejects(
    reader.query('SELECT paper_oauth_restore_witness.seal($1,$2,$3,$4,$5)', [
      owner,
      clientId,
      1,
      crypto.randomUUID(),
      hash(grant1)
    ]),
    (e: CodedError) => e?.code === '42501'
  );
  await assert.rejects(
    writer.query('SELECT paper_oauth_restore_witness.block($1,$2,$3,$4,$5)', [
      owner,
      clientId,
      hash(grant1),
      1,
      crypto.randomUUID()
    ]),
    (e: CodedError) => e?.code === '42501'
  );
  await assert.rejects(
    writer.query('SELECT paper_oauth_restore_witness.resolve_signed_write(' + '$1,$2,$3,$4,$5,$6)', [
      crypto.randomUUID(),
      owner,
      clientId,
      1,
      'aborted',
      null
    ]),
    (e: CodedError) => e?.code === '42501'
  );
  await assert.rejects(
    reconciler.query('SELECT paper_oauth_restore_witness.resolve_signed_write(' + '$1::uuid,$2,$3,$4::bigint,$5,$6)', [
      crypto.randomUUID(),
      owner,
      clientId,
      1,
      'aborted',
      null
    ]),
    (e: CodedError) => e?.code === '42501',
    'Positive-only runtime reconciler cannot attest an arbitrary abort'
  );
  await assert.rejects(
    revoker.query('SELECT paper_oauth_restore_witness.settle_verified_committed(' + '$1::uuid,$2,$3,$4::bigint,$5)', [
      crypto.randomUUID(),
      owner,
      clientId,
      1,
      'bafyre' + 'b'.repeat(53)
    ]),
    (e: CodedError) => e?.code === '42501',
    'Witness revoker cannot manufacture positive signed commit settlement'
  );

  await assert.rejects(
    reconciler.query('SELECT paper_oauth_restore_witness.reserve_signed_write(' + '$1,$2,$3,$4,$5,$6)', [
      owner,
      clientId,
      hash(grant1),
      1,
      crypto.randomUUID(),
      'bafyre' + 'a'.repeat(53)
    ]),
    (e: CodedError) => e?.code === '42883',
    'Obsolete unbound reservation function must not exist'
  );
  await assert.rejects(
    reconciler.query(
      'SELECT paper_oauth_restore_witness.reserve_signed_write(' + '$1,$2,$3,$4::bigint,$5::uuid,$6,$7)',
      [owner, clientId, hash(grant1), 1, crypto.randomUUID(), 'bafyre' + 'a'.repeat(53), 'bafyre' + 'b'.repeat(53)]
    ),
    (e: CodedError) => e?.code === '42501',
    'Reconciler may not reserve a signed operation itself'
  );
  await main.query(
    'INSERT INTO paper_atproto_authority.identities ' +
      '(owner_webid,did,state,managed,revision,source_proof_sha256) ' +
      "VALUES ($1,$2,'active',true,1,$3)",
    [owner, did, hash(owner)]
  );
  await main.query(
    'INSERT INTO paper_atproto_authority.consents ' +
      '(owner_webid,app_uri,grant_uri,state,revision,grant_proof_sha256,' +
      'activation_operation,activation_request_sha256,activation_native_readback_at) ' +
      "VALUES ($1,$2,$3,'active',1,$4,$5,$4,clock_timestamp())",
    [owner, app, grantUri, hash(grantUri), crypto.randomUUID()]
  );
  const issuePg = async (grant: string, expected: number) =>
    String(
      (
        await main.query(
          'SELECT paper_atproto_authority.issue_oauth_generation(' + '$1,$2,$3,$4,$5,$6::bigint,1::bigint) AS rev',
          [owner, app, clientId, grant, scopeHash, expected]
        )
      ).rows[0].rev
    );
  const revokePg = async (grant: string, expected: number) =>
    String(
      (
        await main.query('SELECT paper_atproto_authority.revoke_oauth_generation(' + '$1,$2,$3,$4::bigint) AS rev', [
          owner,
          clientId,
          grant,
          expected
        ])
      ).rows[0].rev
    );
  const genesisCid = 'bafyre' + 'a'.repeat(53);
  const signedCid = 'bafyre' + 'b'.repeat(53);
  const immutableSignedIntents = new Map<string, Buffer>();
  const attestSignedIntent = async (operation: string, phase: 'pending' | 'resolved') => {
    const q = await attestor.query(
      'SELECT paper_oauth_restore_witness.signed_intent_receipt(' + '$1::uuid,$2) AS bytes',
      [operation, phase]
    );
    const bytes = q.rows[0]?.bytes;
    if (!Buffer.isBuffer(bytes) || bytes.length > 512) throw Error('Disposable signed intent receipt unavailable');
    const key = 'paper/oauth-witness/signed-intents/v1/' + operation + '/' + phase;
    // Fixture-only assumed retention; real archive needs independently
    // controlled Object Lock and separate uncached GET/retention readback.
    if (immutableSignedIntents.has(key)) throw Error('Unexpected immutable signed intent overwrite');
    immutableSignedIntents.set(key, Buffer.from(bytes));
    const independentlyRead = immutableSignedIntents.get(key);
    if (!independentlyRead!.equals(bytes)) throw Error('Signed intent receipt readback mismatch');
    const digest = hash(bytes);
    const sealed = await attestor.query(
      'SELECT paper_oauth_restore_witness.seal_signed_intent_receipt(' + '$1::uuid,$2,$3) AS ok',
      [operation, phase, digest]
    );
    if (sealed.rows[0].ok !== true) throw Error('Witness intent receipt SQL seal refused');
    return true;
  };
  const reserve = async (
    db: pg.Client,
    grant: string,
    revision: number,
    operation: string,
    expectedHead = genesisCid,
    proposedHead = signedCid
  ) => {
    const r = await db.query(
      'SELECT paper_oauth_restore_witness.reserve_signed_write(' + '$1,$2,$3,$4::bigint,$5::uuid,$6,$7) AS ok',
      [owner, clientId, hash(grant), revision, operation, expectedHead, proposedHead]
    );
    if (r.rows[0].ok !== true) return false;
    // Never report a successful reservation to the signed writer before
    // the independent attestor has archived the exact PENDING receipt.
    return attestSignedIntent(operation, 'pending');
  };
  const resolve = async (operation: string, revision: number, state: 'committed' | 'aborted', head: string | null) => {
    let result;
    if (state === 'committed') {
      result = await reconciler.query(
        'SELECT paper_oauth_restore_witness.settle_verified_committed(' + '$1::uuid,$2,$3,$4::bigint,$5) AS ok',
        [operation, owner, clientId, revision, head]
      );
    } else if (state === 'aborted') {
      // Test-only privileged recovery after a verified rollback. The
      // restricted runtime reconciler MUST NEVER have abort authority.
      result = await root.query(
        'SELECT paper_oauth_restore_witness.resolve_signed_write(' + '$1::uuid,$2,$3,$4::bigint,$5,$6) AS ok',
        [operation, owner, clientId, revision, 'aborted', null]
      );
    } else throw Error('Unsupported witness settlement state');
    if (result.rows[0].ok !== true) return false;
    // Settlement SQL alone MUST NOT permit a later revocation ACK. A
    // distinct receipt attestor seals the immutable outcome first.
    return attestSignedIntent(operation, 'resolved');
  };
  const readIntent = async (operation: string) =>
    (await reconciler.query('SELECT * FROM paper_oauth_restore_witness.read_signed_write($1::uuid)', [operation]))
      .rows[0];

  const witnessReader = createDisposableOauthWitnessReader({
    pool: {
      async connect() {
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- the fixture connection holds nothing to release
        return { query: (q: pg.QueryConfig) => reader.query(q), release() {} };
      }
    },
    clientIds: [clientId],
    fixtureOnly: true
  });
  const unsuitableReader = createDisposableOauthWitnessReader({
    pool: {
      async connect() {
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- the fixture connection holds nothing to release
        return { query: (q: pg.QueryConfig) => root.query(q), release() {} };
      }
    },
    clientIds: [clientId],
    fixtureOnly: true
  });
  const identity = (grant: string, epoch: string | undefined): OAuthIdentity => ({
    sub: did,
    canonicalAccountId: owner,
    clientId,
    scope,
    consentGrantId: grant,
    oauthPgRevision: epoch,
    dpopJkt: 'a'.repeat(43)
  });
  await assert.rejects(
    unsuitableReader.verify(identity(grant1, '1')),
    (e: CodedError) => e?.code === 'PG_OAUTH_WITNESS_ROLE_UNSAFE'
  );
  // A coherent but lagging PostgreSQL standby must never authorize a grant.
  const standbyReader = createDisposableOauthWitnessReader({
    pool: {
      async connect() {
        return {
          async query(q: pg.QueryConfig) {
            const result = await reader.query(q);
            if (typeof q?.text === 'string' && q.text.includes('pg_catalog.pg_is_in_recovery()')) {
              assert.equal(result.rowCount, 1);
              return { ...result, rows: [{ ...result.rows[0], primary_host: false }] };
            }
            return result;
          },
          // eslint-disable-next-line @typescript-eslint/no-empty-function -- the fixture connection holds nothing to release
          release() {}
        };
      }
    },
    clientIds: [clientId],
    fixtureOnly: true
  });
  await assert.rejects(
    standbyReader.verify(identity(grant1, '1')),
    (e: CodedError) => e?.code === 'PG_OAUTH_WITNESS_ROLE_UNSAFE',
    'An otherwise consistent standby may lag an already acknowledged revoke'
  );
  assert.equal((await root.query('SELECT pg_is_in_recovery() AS standby')).rows[0].standby, false);

  await assert.rejects(
    witnessReader.verify({ ...identity(grant1, '1'), clientId: 'https://attacker.example.org/oauth' }),
    (e: CodedError) => e?.code === 'PG_OAUTH_WITNESS_SCOPE_INVALID'
  );
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  const privateJwk = { ...(await exportJWK(privateKey)), alg: 'ES256' };
  const publicJwk = { ...(await exportJWK(publicKey)), alg: 'ES256' };
  const tokenState = {
    settings: { issuer: 'https://paper.example.org', audience: 'https://paper.example.org', accessTtlSec: 300 },
    ...oauthToken.methods
  };
  const pgCall = async (name: string, p: OAuthIdentity) => {
    if (name === 'jwk.get') return { privateJwk, publicJwk };
    // The account's sign-in fence (utils/oauth-sign-in-fence.mts): this proof raises none.
    if (name === 'triplestore.query') return [];
    if (name === 'oauth-consent.get') {
      const r = await redis.get(consentKey);
      return r ? JSON.parse(r) : null;
    }
    if (name === 'oauth-witness-epoch.verify') return witnessReader.verify(p);
    if (name === 'oauth-pg-epoch.current') {
      if (p.canonicalAccountId !== owner || p.clientId !== clientId || p.scope !== scope) return null;
      const q = await main.query(
        'SELECT paper_atproto_authority.current_oauth_generation(' + '$1,$2,$3,$4,$5) AS revision',
        [owner, app, clientId, p.consentGrantId, scopeHash]
      );
      return q.rows[0].revision === null ? null : String(q.rows[0].revision);
    }
    if (name === 'oauth-pg-epoch.verify') {
      if (p.canonicalAccountId !== owner || p.clientId !== clientId || p.scope !== scope) return false;
      return current(main, p.consentGrantId, p.oauthPgRevision);
    }
    throw Error('Unexpected OAuth witness proof service ' + name);
  };
  const pgCtx = { call: pgCall };
  const issueToken = async (grant: string, epoch: string | undefined) =>
    oauthToken.methods.issueAccessToken.call(tokenState, identity(grant, epoch), pgCtx);
  const introspect = async (jwt: string, ctx: { call: typeof pgCall } = pgCtx) =>
    oauthToken.actions.introspectAccessToken.handler.call(tokenState, { call: ctx.call, params: { token: jwt } });
  const redisOld = JSON.stringify({ canonicalAccountId: owner, clientId, scope, grantId: grant1, revoked: false });
  assert.equal(await redis.set(consentKey, redisOld, 'EX', 180), 'OK');
  const redisSnapshot = await redis.dumpBuffer(consentKey);
  assert.ok(Buffer.isBuffer(redisSnapshot));

  const op1 = crypto.randomUUID();
  assert.equal(await transition(issuer, 'active', grant1, 0, op1), '1');
  assert.equal(await issuePg(grant1, 0), '1');
  assert.equal(await admitted(reader, grant1, 1), false, 'Unsealed witness must never authorize');
  await assert.rejects(
    issueToken(grant1, '1'),
    (e: CodedError) => e?.type === 'INVALID_GRANT',
    'An unsealed witness must block real signed JWT issuance'
  );
  const digest1 = await receipt(attestor, op1, 1);
  assert.ok(Buffer.isBuffer(digest1) && digest1.length === 32);
  // DISPOSABLE storage substitute: only this test owns the in-memory map.
  // The actual candidate enforces independent lock verification, create-only
  // writes, uncached exact readback and a separate witness SQL attestor role.
  // This does NOT imply an R2/MinIO bucket or a deployed lock exists.
  const immutable = new Map<string, Buffer>();
  const wormAttestor = (createDisposableWormEpochAttestor as CreateWormAttestor)({
    fixtureOnly: true,
    readUnsealed: async (p: { owner: string; clientId: string; operationId: string; revision: string }) => {
      assert.equal(p.owner, owner);
      assert.equal(p.clientId, clientId);
      return receipt(attestor, p.operationId, p.revision);
    },
    putIfAbsent: async (key: string, bytes: Buffer, condition: { ifNoneMatch: string }) => {
      assert.equal(condition.ifNoneMatch, '*');
      if (immutable.has(key)) throw Error('Simulated immutable receipt overwrite');
      immutable.set(key, Buffer.from(bytes));
    },
    getIndependent: async (key: string) => immutable.get(key) ?? null,
    verifyRetention: async () => true, // disposable-only assumed lock predicate
    seal: async (p: { operationId: string; revision: string; eventHash: Buffer }) =>
      seal(attestor, p.operationId, p.revision, p.eventHash)
  });
  const attest = async (revision: number, operationId: string) =>
    wormAttestor.attestEpoch({
      owner,
      clientId,
      revision: String(revision),
      operationId
    });
  assert.equal(await seal(attestor, op1, 1, hash('forged receipt')), false);
  assert.equal(await attest(1, op1), true);
  assert.equal(immutable.size, 1);
  // Explicit disposable v6 gate: no issuer/revoker/attestor credential is
  // available to this restricted reader. Highest epoch bytes are retrieved
  // from an immutable *test Map*, never from the restored PostgreSQL rows.
  process.env.PAPER_OAUTH_WORM_HIGHWATER_DISPOSABLE = 'confirmed';
  const witnessPool = {
    async connect() {
      // eslint-disable-next-line @typescript-eslint/no-empty-function -- the fixture connection holds nothing to release
      return { query: (q: pg.QueryConfig) => reader.query(q), release() {} };
    }
  };
  assert.throws(
    () =>
      createDisposableOauthWitnessReader({
        pool: witnessPool,
        clientIds: [clientId],
        fixtureOnly: true
      }),
    (e: CodedError) => e?.code === 'PG_OAUTH_HIGHWATER_NOT_RELEASED',
    'No immutable receipt resolver means no high-water admission'
  );
  // Exercise the actual S3 COMPLIANCE *API verifier* against the already
  // separately stored, write-once disposable receipts, then pass its exact
  // version-verified bytes through the restricted PG18 v6 checkpoint.
  // This emulates S3 metadata; it is NOT a real locked cloud bucket.
  process.env.PAPER_OAUTH_S3_COMPLIANCE_DISPOSABLE = 'confirmed';
  const commandNames = [
    'PutObjectCommand',
    'HeadObjectCommand',
    'GetObjectCommand',
    'GetObjectRetentionCommand',
    'GetBucketVersioningCommand',
    'GetObjectLockConfigurationCommand',
    'ListObjectVersionsCommand'
  ];
  const commands = Object.fromEntries(
    commandNames.map(kind => [
      kind,
      class {
        declare kind: string;
        declare input: S3Input;
        constructor(input: S3Input) {
          this.kind = kind;
          this.input = input;
        }
      }
    ])
  );
  let maskRetainedEpoch = false;
  const objectVersion = (key: string) => 'retained-' + hash(key).toString('hex').slice(0, 32);
  const independentS3Reader = {
    async send(command: { kind: string; input: S3Input }) {
      const { kind, input } = command;
      assert.equal(
        input.ExpectedBucketOwner,
        '123456789012',
        'Witness readback must bind every S3 request to independent owner'
      );
      const key = input.Key;
      const bytes = immutable.get(key);
      if (kind === 'GetBucketVersioningCommand') return { Status: 'Enabled' };
      if (kind === 'GetObjectLockConfigurationCommand')
        return {
          ObjectLockConfiguration: {
            ObjectLockEnabled: 'Enabled',
            Rule: { DefaultRetention: { Mode: 'COMPLIANCE', Days: 400 } }
          }
        };
      if (kind === 'ListObjectVersionsCommand') {
        const all = [...immutable.entries()]
          .filter(([k]) => k.startsWith(input.Prefix))
          .sort(([a], [b]) => a.localeCompare(b));
        const entries = input.KeyMarker ? all.filter(([k]) => k > input.KeyMarker!) : all;
        return {
          Versions: entries.map(([k, v]) => ({
            Key: k,
            VersionId: objectVersion(k),
            IsLatest: true,
            Size: v.length
          })),
          DeleteMarkers: maskRetainedEpoch ? [{ Key: all.at(-1)?.[0] || '', VersionId: 'marker', IsLatest: true }] : [],
          IsTruncated: false
        };
      }
      if (!bytes) throw Error('Independent locked S3 receipt absent');
      if (kind === 'HeadObjectCommand')
        return { VersionId: objectVersion(key), ContentLength: bytes.length, DeleteMarker: false };
      if (kind === 'GetObjectRetentionCommand')
        return { Retention: { Mode: 'COMPLIANCE', RetainUntilDate: new Date(Date.now() + 401 * 86400000) } };
      if (kind === 'GetObjectCommand') return { VersionId: objectVersion(key), Body: Buffer.from(bytes) };
      throw Error('Unexpected independent S3 operation ' + kind);
    }
  };
  const s3Archive = (createS3ComplianceReceiptArchive as CreateComplianceArchive)({
    writer: {
      async send() {
        throw Error('High-water reader must not write');
      }
    },
    reader: independentS3Reader,
    commands,
    bucket: 'paper-witness-disposable-receipts',
    expectedBucketOwner: '123456789012',
    minRetentionDays: 400,
    minRemainingDays: 30,
    fixtureOnly: true
  });
  const newestImmutableReceipt = async ({ owner: subject, clientId: audience, signal }: ReceiptScope) => {
    assert.equal(subject, owner);
    assert.equal(audience, clientId);
    assert.equal(signal.aborted, false);
    return s3Archive.readLatestEpoch({ owner: subject, clientId: audience });
  };
  const highWaterReader = createDisposableOauthWitnessReader({
    pool: witnessPool,
    clientIds: [clientId],
    fixtureOnly: true,
    readImmutableHeadReceipt: newestImmutableReceipt
  });
  assert.equal(
    await highWaterReader.verify(identity(grant1, '1')),
    true,
    'Current sealed grant must match latest independently retained receipt'
  );
  // An S3 delete marker must not mask a retained revocation/epoch.
  maskRetainedEpoch = true;
  await assert.rejects(
    highWaterReader.verify(identity(grant1, '1')),
    (e: CodedError) => e?.code === 'PG_OAUTH_WITNESS_UNAVAILABLE',
    'A delete marker must deny current OAuth admission'
  );
  maskRetainedEpoch = false;
  const noArchiveReader = createDisposableOauthWitnessReader({
    pool: witnessPool,
    clientIds: [clientId],
    fixtureOnly: true,
    readImmutableHeadReceipt: async () => null
  });
  await assert.rejects(
    noArchiveReader.verify(identity(grant1, '1')),
    (e: CodedError) => e?.code === 'PG_OAUTH_HIGHWATER_INVALID',
    'A missing external archive cannot authorize'
  );
  const foreignArchiveReader = createDisposableOauthWitnessReader({
    pool: witnessPool,
    clientIds: [clientId],
    fixtureOnly: true,
    readImmutableHeadReceipt: async () =>
      Buffer.from(
        JSON.stringify({
          ...JSON.parse(
            (await newestImmutableReceipt({ owner, clientId, signal: new AbortController().signal })).toString('utf8')
          ),
          subject: 'f'.repeat(64)
        })
      )
  });
  await assert.rejects(
    foreignArchiveReader.verify(identity(grant1, '1')),
    (e: CodedError) => e?.code === 'PG_OAUTH_HIGHWATER_SCOPE_INVALID',
    'An immutable receipt for another owner/client cannot authorize'
  );
  const reformattedArchiveReader = createDisposableOauthWitnessReader({
    pool: witnessPool,
    clientIds: [clientId],
    fixtureOnly: true,
    readImmutableHeadReceipt: async (scope: ReceiptScope) =>
      Buffer.from(JSON.stringify(JSON.parse((await newestImmutableReceipt(scope)).toString('utf8')), null, 2), 'utf8')
  });
  await assert.rejects(
    reformattedArchiveReader.verify(identity(grant1, '1')),
    (e: CodedError) => e?.code === 'PG_OAUTH_HIGHWATER_INVALID',
    'A byte-different receipt body cannot silently replace sealed bytes'
  );

  assert.equal(await admitted(reader, grant1, 1), true);
  const firstJwt = await issueToken(grant1, '1');
  assert.equal((await introspect(firstJwt)).active, true);
  await assert.rejects(issueToken(grant1, undefined), (e: CodedError) => e?.type === 'INVALID_GRANT');
  const unavailableCtx = {
    call: async (name: string, p: OAuthIdentity) => {
      if (name === 'oauth-witness-epoch.verify') throw Error('Witness network partition');
      return pgCall(name, p);
    }
  };
  assert.equal(
    (await introspect(firstJwt, unavailableCtx)).active,
    false,
    'A cached signed JWT must not survive independent witness outage'
  );
  await assert.rejects(
    oauthToken.methods.issueAccessToken.call(tokenState, identity(grant1, '1'), unavailableCtx),
    (e: CodedError) => e?.type === 'INVALID_GRANT'
  );
  assert.equal(
    (await introspect(firstJwt)).active,
    true,
    'Witness recovery may resume without cached positive authority'
  );

  // A signer reserves a durable witness intent BEFORE primary PG commit.
  // The revoker cannot ACK while a process crash/unknown COMMIT might
  // still materialize a signed repo mutation after that ACK.
  const writeOp = crypto.randomUUID();
  assert.equal(await reserve(writer, grant1, 1, writeOp), true);
  const initialIntent = await readIntent(writeOp);
  assert.equal(initialIntent.state, 'pending');
  assert.equal(initialIntent.expected_head_cid, genesisCid);
  assert.equal(initialIntent.proposed_head_cid, signedCid);
  assert.ok(Buffer.from(initialIntent.grant_sha256).equals(hash(grant1)));
  assert.equal(
    await reserve(writer, grant1, 1, crypto.randomUUID(), genesisCid, genesisCid),
    false,
    'A signer cannot reserve an unchanged signed head'
  );
  assert.equal(
    await reserve(writer, grant1, 1, writeOp),
    false,
    'A replay must not allocate a second signing operation'
  );
  assert.equal(
    await reserve(writer, grant2, 1, crypto.randomUUID()),
    false,
    'A signer cannot reserve with an unrelated grant hash'
  );
  assert.equal(
    await reserve(writer, grant1, 2, crypto.randomUUID()),
    false,
    'A signer cannot reserve a noncurrent generation'
  );
  const wouldBlock = crypto.randomUUID();
  await assert.rejects(
    transition(revoker, 'blocked', grant1, 1, wouldBlock),
    (e: CodedError) => e?.code === 'P0001',
    'Revocation must NOT ACK while any signed write could still COMMIT'
  );
  assert.equal(
    (await introspect(firstJwt)).active,
    true,
    'Failed revocation leaves previous witness generation unchanged'
  );
  assert.equal(
    await resolve(writeOp, 1, 'committed', genesisCid),
    false,
    'Reconciler cannot attest a write without a changed signed head'
  );
  assert.equal(
    await resolve(writeOp, 1, 'committed', 'bafyre' + 'c'.repeat(53)),
    false,
    'An unrelated valid-looking CID cannot settle another signed operation'
  );
  assert.equal((await readIntent(writeOp)).state, 'pending');
  assert.equal(await resolve(writeOp, 1, 'committed', signedCid), true);
  assert.equal((await readIntent(writeOp)).state, 'committed');
  assert.equal(await resolve(writeOp, 1, 'aborted', null), false, 'A resolved intent is immutable');

  // Fail closed on an unresolved writer crash; no timeout or cache may
  // silently clear the barrier. An independent reconciler alone can
  // attest an aborted write AFTER proving the primary commit impossible.
  const uncertain = crypto.randomUUID();
  assert.equal(await reserve(writer, grant1, 1, uncertain), true);
  await assert.rejects(
    transition(revoker, 'blocked', grant1, 1, crypto.randomUUID()),
    (e: CodedError) => e?.code === 'P0001'
  );
  assert.equal((await readIntent(uncertain)).state, 'pending');
  assert.equal(await resolve(uncertain, 1, 'aborted', null), true);
  assert.equal((await readIntent(uncertain)).state, 'aborted');

  // The same witness also fences a *real signed* reference-MST commit on
  // canonical PG: the UUID is journaled atomically with the signed head
  // and the independently verified native outbox, not merely in memory.
  if (process.env.PAPER_OAUTH_WITNESS_SIGNED_REPO_DISPOSABLE === 'confirmed') {
    const entry = process.env.ATPROTO_REFERENCE_REPO_ENTRY || '';
    if (!entry.startsWith('/')) throw Error('Pinned ATProto reference is mandatory');
    const reference = await import(pathToFileURL(entry).href);
    const { createSignedRepoProofStore } = await import('../candidates/atproto-signed-repo-proof/store.mjs');
    const { createReferenceMstWriter } = await import(
      '../candidates/atproto-signed-repo-proof/reference-mst-writer.mjs'
    );
    await main.query(await sql('../candidates/atproto-signed-repo-proof/schema.sql'));
    madeRepo = true;
    await main.query(await sql('../candidates/atproto-signed-repo-proof/single-record-mutation.sql'));
    await main.query(await sql('../candidates/atproto-signed-repo-proof/pg-witness-signed-head-correlation.sql'));
    repoPool = new Pool({
      connectionString: mainDsn,
      max: 4,
      connectionTimeoutMillis: 3000,
      query_timeout: 9000,
      idleTimeoutMillis: 2000,
      allowExitOnIdle: true
    });
    const keypair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
    const signing = {
      publicKeyPem: keypair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      signer: async (bytes: Buffer) =>
        crypto.sign('sha256', bytes, {
          key: keypair.privateKey,
          dsaEncoding: 'ieee-p1363'
        })
    };
    const genesis = await (createSignedRepoProofStore as unknown as CreateRepoStore)({
      pool: repoPool,
      fixtureOnly: true
    }).bootstrap({ accountId: owner, did, ...signing });
    const ready = await repoPool!.query(
      'UPDATE paper_atproto_repo_proof.rdf_projection_jobs SET ' +
        "state='applied',lease_epoch=lease_epoch+1,applied_at=clock_timestamp() " +
        "WHERE account_id=$1 AND did=$2 AND head_cid=$3 AND state='pending' " +
        'RETURNING generation',
      [owner, did, genesis.commitCid]
    );
    assert.equal(ready.rowCount, 1);
    // Independent reconciler uses a distinct READ ONLY primary PG login.
    primaryReaderName = 'paper_witness_primary_reader_' + salt;
    const primarySecret = crypto.randomBytes(18).toString('hex');
    await main.query(
      'CREATE ROLE ' +
        id(primaryReaderName) +
        ' LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION ' +
        "NOBYPASSRLS PASSWORD '" +
        primarySecret +
        "'"
    );
    await main.query('GRANT USAGE ON SCHEMA paper_atproto_repo_proof TO ' + id(primaryReaderName));
    await main.query(
      'GRANT SELECT ON ' +
        ['repos', 'record_mutations', 'native_event_outbox', 'blocks']
          .map(table => 'paper_atproto_repo_proof.' + table)
          .join(',') +
        ' TO ' +
        id(primaryReaderName)
    );
    const primaryUrl = new URL(mainDsn);
    primaryUrl.username = primaryReaderName;
    primaryUrl.password = primarySecret;
    primaryReaderPool = new Pool({
      connectionString: primaryUrl.toString(),
      max: 2,
      connectionTimeoutMillis: 3000,
      query_timeout: 8500,
      idleTimeoutMillis: 2000,
      allowExitOnIdle: true
    });
    await assert.rejects(
      primaryReaderPool!.query(
        'UPDATE paper_atproto_repo_proof.repos SET generation=generation ' + 'WHERE account_id=$1',
        [owner]
      ),
      (e: CodedError) => e?.code === '42501'
    );
    const { createIndependentWitnessCommitReconciler } = await import(
      '../candidates/atproto-signed-repo-proof/independent-witness-commit-reconciler.mjs'
    );
    const trustedSettlement = {
      primaryPool: primaryReaderPool,
      reference,
      fixtureOnly: true,
      readWitnessIntent: readIntent,
      settleCommitted: async (p: {
        owner: string;
        clientId: string;
        operationId: string;
        revision: number;
        commitCid: string;
      }) => {
        assert.equal(p.owner, owner);
        assert.equal(p.clientId, clientId);
        return resolve(p.operationId, p.revision, 'committed', p.commitCid);
      },
      resolveSigningKey: async (p: { owner: string; did: string; commitCid?: string }) => {
        assert.equal(p.owner, owner);
        assert.equal(p.did, did);
        return signing.publicKeyPem;
      }
    };
    const committedReconciler = (createIndependentWitnessCommitReconciler as CreateCommitReconciler)(trustedSettlement);
    const untrustedPrimary = (createIndependentWitnessCommitReconciler as CreateCommitReconciler)({
      ...trustedSettlement,
      primaryPool: repoPool
    });
    assert.equal(
      await committedReconciler.reconcileCommitted(crypto.randomUUID()),
      false,
      'No primary evidence can never imply a successful settlement'
    );
    assert.throws(
      () =>
        (createReferenceMstWriter as unknown as CreateMstWriter)({
          pool: repoPool,
          reference,
          fixtureOnly: true,
          authorize: async () => true,
          lockCanonicalConsent: async () => true
        }),
      (e: CodedError) => e?.code === 'REFERENCE_MST_EXTERNAL_WITNESS_NOT_RELEASED',
      'Witness-enabled signed writer cannot run without its reservation gate'
    );
    // A v5-enabled signed writer may not start its primary PG transaction
    // with only a reserved SQL row; it requires independently sealed WORM
    // proof through a *distinct* witness read-only verifier callback.
    process.env.PAPER_OAUTH_WORM_INTENTS_DISPOSABLE = 'confirmed';
    assert.throws(
      () =>
        (createReferenceMstWriter as unknown as CreateMstWriter)({
          pool: repoPool,
          reference,
          fixtureOnly: true,
          authorize: async () => true,
          lockCanonicalConsent: async () => true,
          reserveWitnessIntent: async () => true
        }),
      (e: CodedError) => e?.code === 'REFERENCE_MST_WORM_INTENT_NOT_RELEASED',
      'v5 must refuse signer creation without sealed receipt verifier'
    );
    const witnessed: WitnessScope[] = [];
    const repoWriter = (createReferenceMstWriter as unknown as CreateMstWriter)({
      pool: repoPool,
      reference,
      fixtureOnly: true,
      authorize: async ({ accountId, did: subject, scope }: { accountId: string; did: string; scope: string }) =>
        accountId === owner &&
        subject === did &&
        scope === 'atproto:record-write' &&
        (await admitted(reader, grant1, 1)),
      lockCanonicalConsent: async (tx: pg.Client, { accountId, did: subject }: { accountId: string; did: string }) => {
        if (accountId !== owner || subject !== did) return false;
        const r = await tx.query(
          'SELECT paper_atproto_authority.lock_oauth_generation_for_write(' + '$1,$2,$3,$4,$5,$6::bigint) AS ok',
          [owner, app, clientId, grant1, scopeHash, 1]
        );
        return r.rows[0]?.ok === true;
      },
      reserveWitnessIntent: async (scope: WitnessScope) => {
        assert.equal(scope.accountId, owner);
        assert.equal(scope.did, did);
        assert.equal(scope.expectedCommitCid, genesis.commitCid);
        assert.match(scope.proposedCommitCid, /^bafyre[a-z2-7]{53}$/u);
        const ok = await reserve(
          writer,
          grant1,
          1,
          scope.operationId,
          scope.expectedCommitCid,
          scope.proposedCommitCid
        );
        if (ok) witnessed.push(scope);
        return ok;
      },
      verifyWitnessIntentSealed: async (scope: WitnessScope) => {
        const q = await writer.query(
          'SELECT paper_oauth_restore_witness.verify_sealed_signed_intent(' + '$1::uuid,$2,$3,$4::bigint,$5,$6) AS ok',
          [scope.operationId, owner, clientId, 1, scope.expectedCommitCid, scope.proposedCommitCid]
        );
        return q.rows[0].ok === true;
      }
    });
    const mutation = {
      accountId: owner,
      did,
      expectedCommitCid: genesis.commitCid,
      expectedRev: genesis.rev,
      action: 'create',
      path: 'app.bsky.feed.post/3jzm3xwpf342a',
      record: {
        $type: 'app.bsky.feed.post',
        text: 'Independent witness-fenced reference MST',
        createdAt: '2026-11-21T00:00:00.000Z'
      },
      ...signing
    };
    // Force a crash *after* the signed block INSERT inside primary PG but
    // before COMMIT: rollback removes repo effects, independent intent
    // must remain pending until the recovery actor verifies the abort.
    await assert.rejects(
      repoWriter.write({
        ...mutation,
        testFailAfterBlocks: true
      }),
      (e: CodedError) => e?.code === 'REFERENCE_MST_TEST_INJECTED_FAILURE'
    );
    assert.equal(witnessed.length, 1);
    const crashOp = witnessed[0]!.operationId;
    assert.equal((await readIntent(crashOp)).state, 'pending');
    assert.equal(
      await committedReconciler.reconcileCommitted(crashOp),
      false,
      'A missing rolled-back commit can NEVER imply successful settlement'
    );
    assert.equal((await readIntent(crashOp)).state, 'pending');
    assert.equal(
      (
        await repoWriter.verify({
          accountId: owner,
          did,
          publicKeyPem: signing.publicKeyPem,
          path: mutation.path
        })
      ).commitCid,
      genesis.commitCid
    );
    assert.equal(
      (await repoPool!.query('SELECT count(*)::int AS n FROM paper_atproto_repo_proof.record_mutations')).rows[0].n,
      0,
      'Rolled-back signed transaction left no mutation'
    );
    await assert.rejects(
      transition(revoker, 'blocked', grant1, 1, crypto.randomUUID()),
      (e: CodedError) => e?.code === 'P0001'
    );
    assert.equal(await resolve(crashOp, 1, 'aborted', null), true);
    assert.equal((await readIntent(crashOp)).state, 'aborted');
    const signed = await repoWriter.write(mutation);
    assert.equal(signed.verified, true);
    assert.notEqual(signed.commitCid, genesis.commitCid);
    assert.equal(witnessed.length, 2);
    const op = witnessed[1]!.operationId;
    const actualIntent = await readIntent(op);
    assert.equal(actualIntent.state, 'pending');
    assert.equal(actualIntent.expected_head_cid, genesis.commitCid);
    assert.equal(actualIntent.proposed_head_cid, signed.commitCid);
    const audit = await repoPool!.query(
      'SELECT witness_operation_id::text AS op FROM ' +
        'paper_atproto_repo_proof.record_mutations ' +
        'WHERE did=$1 AND commit_cid=$2',
      [did, signed.commitCid]
    );
    assert.equal(audit.rowCount, 1);
    assert.equal(audit.rows[0].op, op);
    const outbox = await repoPool!.query(
      'SELECT kind,status,blocked_at FROM ' +
        'paper_atproto_repo_proof.native_event_outbox ' +
        'WHERE did=$1 AND commit_cid=$2',
      [did, signed.commitCid]
    );
    assert.equal(outbox.rowCount, 1);
    assert.equal(outbox.rows[0].kind, 'at.commit.v1');
    assert.equal(outbox.rows[0].blocked_at, null);
    assert.equal(
      (
        await repoWriter.verify({
          accountId: owner,
          did,
          publicKeyPem: signing.publicKeyPem,
          path: 'app.bsky.feed.post/3jzm3xwpf342a'
        })
      ).commitCid,
      signed.commitCid
    );
    await assert.rejects(
      transition(revoker, 'blocked', grant1, 1, crypto.randomUUID()),
      (e: CodedError) => e?.code === 'P0001'
    );
    await assert.rejects(
      repoPool!.query(
        'UPDATE paper_atproto_repo_proof.record_mutations ' +
          'SET witness_operation_id=NULL WHERE did=$1 AND commit_cid=$2',
        [did, signed.commitCid]
      ),
      (e: CodedError) => e?.code === 'P0001'
    );
    assert.equal(await resolve(op, 1, 'committed', genesis.commitCid), false);
    assert.equal(
      await resolve(op, 1, 'committed', signedCid),
      false,
      'Reference-MST operation cannot be settled using a foreign signed CID'
    );
    await assert.rejects(
      untrustedPrimary.reconcileCommitted(op),
      (e: CodedError) => e?.code === 'WITNESS_RECONCILER_PRIMARY_ROLE_UNSAFE',
      'Superuser primary SQL cannot count as independent signed proof'
    );
    const otherKey = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
    const wrongSigner = (createIndependentWitnessCommitReconciler as CreateCommitReconciler)({
      ...trustedSettlement,
      resolveSigningKey: async () => otherKey.publicKey.export({ format: 'pem', type: 'spki' }).toString()
    });
    await assert.rejects(
      wrongSigner.reconcileCommitted(op),
      (e: CodedError) => e?.code === 'WITNESS_RECONCILER_SIGNATURE_INVALID',
      'An unrelated key cannot attest a witnessed signed commit'
    );
    const wrongHistoricSigner = (createIndependentWitnessCommitReconciler as CreateCommitReconciler)({
      ...trustedSettlement,
      resolveSigningKey: async (p: { commitCid: string }) =>
        p.commitCid === genesis.commitCid
          ? otherKey.publicKey.export({ format: 'pem', type: 'spki' }).toString()
          : signing.publicKeyPem
    });
    await assert.rejects(
      wrongHistoricSigner.reconcileCommitted(op),
      (e: CodedError) => e?.code === 'WITNESS_RECONCILER_SIGNATURE_INVALID',
      'A valid proposed signature does not authenticate an older head'
    );
    assert.equal((await readIntent(op)).state, 'pending');
    assert.equal(
      await committedReconciler.reconcileCommitted(op),
      true,
      'Independent read-only primary proof matches exact signed CID'
    );
    assert.equal((await readIntent(op)).state, 'committed');
    assert.equal(await committedReconciler.reconcileCommitted(op), false, 'Resolved operation cannot be settled again');
    console.log(
      'PASS: real signed reference MST, atomic canonical PG witness UUID/outbox and independent PG18 revoke barrier until verified signed head settlement'
    );
  } else if (process.env.PAPER_OAUTH_WITNESS_SIGNED_REPO_DISPOSABLE !== undefined) {
    throw Error('Invalid signed reference MST disposable gate');
  }

  assert.equal(
    JSON.parse((await redis.get(consentKey))!).revoked,
    false,
    'Active Redis grant remains the pre-revocation snapshot'
  );

  // ACK revocation in independent witness FIRST, before even attempting
  // canonical PG and ephemeral Redis; no cross-store distributed atomicity.
  const revokeOp = crypto.randomUUID();
  assert.equal(await transition(revoker, 'blocked', grant1, 1, revokeOp), '2');
  assert.equal(await admitted(reader, grant1, 1), false, 'Independent witness must deny old token immediately');
  assert.equal(
    await reserve(writer, grant1, 1, crypto.randomUUID()),
    false,
    'No new durable write intent after revocation ACK'
  );
  assert.equal((await introspect(firstJwt)).active, false, 'The signed JWT must be denied immediately on witness ACK');
  await assert.rejects(issueToken(grant1, '1'), (e: CodedError) => e?.type === 'INVALID_GRANT');
  assert.equal(await revokePg(grant1, 1), '2');
  await redis.set(consentKey, JSON.stringify({ owner, clientId, grantId: grant1, revoked: true }), 'EX', 180);
  assert.equal(await attest(2, revokeOp), true);
  assert.equal(immutable.size, 2);

  // Model a logically restored pre-revocation PostgreSQL row. This is
  // NOT physical PITR: genuine restore, WAL/failover, and WORM readback
  // are explicit remaining hosted acceptance gates.
  await main.query(
    "UPDATE paper_atproto_authority.oauth_generations SET state='active'," +
      'revision=1,grant_id=$2,scope_sha256=$3 WHERE owner_webid=$1',
    [owner, grant1, scopeHash]
  );
  assert.equal(await redis.restore(consentKey, 120000, redisSnapshot!, 'REPLACE'), 'OK');
  assert.equal(
    await current(main, grant1, 1),
    true,
    'The restored primary alone would incorrectly accept stale authority'
  );
  assert.equal(JSON.parse((await redis.get(consentKey))!).revoked, false);
  assert.equal(
    await admitted(reader, grant1, 1),
    false,
    'Independently intact witness rejects both restored PG and Redis'
  );
  assert.equal((await introspect(firstJwt)).active, false, 'Restored PG and Redis cannot reactivate a real signed JWT');
  // Simulate BOTH database failure domains rewound: this is a deliberate
  // privileged logical-row model, NOT a physical WAL/PITR restore. The
  // unmodified external archive still contains the newer blocked epoch.
  const blocked = await root.query(
    'SELECT event_sha256 FROM paper_oauth_restore_witness.events ' +
      'WHERE owner_webid=$1 AND client_id=$2 AND revision=2',
    [owner, clientId]
  );
  assert.equal(blocked.rowCount, 1);
  await root.query(
    'UPDATE paper_oauth_restore_witness.current_epochs SET ' +
      "revision=1,state='active',grant_sha256=$3,operation_id=$4::uuid," +
      'event_sha256=$5,sealed=true WHERE owner_webid=$1 AND client_id=$2',
    [owner, clientId, hash(grant1), op1, digest1]
  );
  assert.equal(await wverify(reader, grant1, 1), true, 'Rewound witness would mistake a revoked old grant for active');
  assert.equal(
    (await introspect(firstJwt)).active,
    true,
    'Legacy dual-rewound SQL-only admission exposes the rollback threat'
  );
  assert.equal(
    await highWaterReader.verify(identity(grant1, '1')),
    false,
    'High-water from immutable archive rejects an old witness revision'
  );
  const highWaterCtx = {
    call: async (name: string, p: OAuthIdentity) =>
      name === 'oauth-witness-epoch.verify' ? highWaterReader.verify(p) : pgCall(name, p)
  };
  assert.equal(
    (await introspect(firstJwt, highWaterCtx)).active,
    false,
    'Real JWT introspection must reject dual PG/Redis rollback'
  );
  await root.query(
    'UPDATE paper_oauth_restore_witness.current_epochs SET ' +
      "revision=2,state='blocked',grant_sha256=$3,operation_id=$4::uuid," +
      'event_sha256=$5,sealed=true WHERE owner_webid=$1 AND client_id=$2',
    [owner, clientId, hash(grant1), revokeOp, blocked.rows[0].event_sha256]
  );
  assert.equal(await wverify(reader, grant1, 1), false);
  assert.equal(await highWaterReader.verify(identity(grant1, '1')), false);
  assert.equal(await transition(issuer, 'active', grant2, 1, crypto.randomUUID()), '0');
  assert.equal(await transition(revoker, 'blocked', grant1, 1, crypto.randomUUID()), '0');
  const op3 = crypto.randomUUID();
  assert.equal(await transition(issuer, 'active', grant2, 2, op3), '3');
  assert.equal(await admitted(reader, grant2, 3), false, 'A newer unsealed witness may NOT promote a restored primary');
  // Restore operator first catches up PG to witnessed state; no blind
  // retry or automatic reapproval after PITR without fresh owner login.
  await main.query(
    "UPDATE paper_atproto_authority.oauth_generations SET state='blocked'," + 'revision=2 WHERE owner_webid=$1',
    [owner]
  );
  assert.equal(await issuePg(grant2, 2), '3');
  assert.equal(
    await redis.set(
      consentKey,
      JSON.stringify({
        canonicalAccountId: owner,
        clientId,
        scope,
        grantId: grant2,
        revoked: false
      }),
      'EX',
      180
    ),
    'OK'
  );
  assert.equal(await admitted(reader, grant2, 3), false);
  assert.equal(
    await reserve(writer, grant2, 3, crypto.randomUUID()),
    false,
    'Unsealed new epoch cannot reserve a signed repo transaction'
  );
  await assert.rejects(
    issueToken(grant2, '3'),
    (e: CodedError) => e?.type === 'INVALID_GRANT',
    'A real JWT signer must reject an unsealed new epoch'
  );
  assert.equal(await attest(3, op3), true);
  assert.equal(immutable.size, 3);
  assert.equal(await admitted(reader, grant2, 3), true);
  const freshWrite = crypto.randomUUID();
  assert.equal(await reserve(writer, grant2, 3, freshWrite), true);
  await assert.rejects(
    transition(revoker, 'blocked', grant2, 3, crypto.randomUUID()),
    (e: CodedError) => e?.code === 'P0001'
  );
  assert.equal(await resolve(freshWrite, 3, 'aborted', null), true);
  const secondJwt = await issueToken(grant2, '3');
  assert.equal((await introspect(secondJwt)).active, true);
  assert.equal((await introspect(firstJwt)).active, false);
  assert.equal(await admitted(reader, grant1, 1), false);
  const oldOp = crypto.randomUUID();
  assert.equal(
    await transition(issuer, 'active', grant1, 3, oldOp),
    '0',
    'Old grant digest cannot be reused at a later epoch'
  );
  const op4 = crypto.randomUUID();
  assert.equal(
    await highWaterReader.verify(identity(grant2, '3')),
    true,
    'Newly approved epoch may authorize when independently archived'
  );
  const racingReader = createDisposableOauthWitnessReader({
    pool: witnessPool,
    clientIds: [clientId],
    fixtureOnly: true,
    readImmutableHeadReceipt: async (scope: ReceiptScope) => {
      // Revoke exactly between two restricted PG checkpoint reads.
      // A single SQL SELECT followed by a cached positive result would
      // incorrectly admit this now-blocked grant.
      assert.equal(await transition(revoker, 'blocked', grant2, 3, op4), '4');
      return newestImmutableReceipt(scope);
    }
  });
  assert.equal(
    await racingReader.verify(identity(grant2, '3')),
    false,
    'Concurrent revocation during external readback must deny admission'
  );
  assert.equal(await attest(4, op4), true);
  assert.equal(await highWaterReader.verify(identity(grant2, '3')), false);
  assert.equal(await admitted(reader, grant2, 3), false);
  assert.equal((await introspect(secondJwt)).active, false);
  assert.equal(await transition(revoker, 'blocked', grant2, 3, crypto.randomUUID()), '0');
  console.log(
    'PASS: commit-only runtime reconciler, separate privileged disposable rollback, bounded independent WORM epoch readback attestor, restricted primary signed-head proof and real JWT restore fence; release CLOSED'
  );
}
const watchdog = setTimeout(() => {
  console.error('Witness proof timed out');
  process.exit(1);
}, 100000);
try {
  await mainTest();
} catch (e) {
  error = e;
  process.exitCode = 1;
  console.error((e as CodedError)?.stack || String(e));
} finally {
  const errs: unknown[] = [];
  for (const c of clients.reverse())
    try {
      await c.end();
    } catch (e) {
      errs.push(e);
    }
  if (madeWitness)
    try {
      await root.query('DROP SCHEMA paper_oauth_restore_witness CASCADE');
    } catch (e) {
      errs.push(e);
    }
  for (const role of accounts.reverse())
    try {
      await root.query('DROP ROLE IF EXISTS ' + id(role));
    } catch (e) {
      errs.push(e);
    }
  if (madeWitness)
    for (const role of Object.values(roles).filter(Boolean) as string[])
      try {
        await root.query('DROP ROLE IF EXISTS ' + id(role));
      } catch (e) {
        errs.push(e);
      }
  if (primaryReaderPool)
    try {
      await primaryReaderPool.end();
    } catch (e) {
      errs.push(e);
    }
  if (repoPool)
    try {
      await repoPool.end();
    } catch (e) {
      errs.push(e);
    }
  if (madeRepo)
    try {
      await main.query('DROP SCHEMA paper_atproto_repo_proof CASCADE');
    } catch (e) {
      errs.push(e);
    }
  if (primaryReaderName)
    try {
      await main.query('DROP ROLE IF EXISTS ' + id(primaryReaderName));
    } catch (e) {
      errs.push(e);
    }
  if (madeMain)
    try {
      await main.query('DROP SCHEMA paper_atproto_authority CASCADE');
    } catch (e) {
      errs.push(e);
    }
  if (madeMain)
    for (const role of [
      'paper_oauth_epoch_issuer',
      'paper_oauth_epoch_revoker',
      'paper_oauth_epoch_reader',
      'paper_oauth_epoch_signer',
      'paper_atproto_consent_issuer',
      'paper_atproto_consent_attestor',
      'paper_atproto_authority_importer',
      'paper_atproto_authority_revoker',
      'paper_atproto_authority_reader'
    ])
      try {
        await main.query('DROP ROLE IF EXISTS ' + id(role));
      } catch (e) {
        errs.push(e);
      }
  if (redis.status === 'ready') {
    try {
      await redis.del(redisKey);
    } catch (e) {
      errs.push(e);
    }
    try {
      await redis.quit();
    } catch (e) {
      errs.push(e);
      redis.disconnect();
    }
  } else redis.disconnect();
  for (const c of [root, main])
    try {
      await c.end();
    } catch (e) {
      errs.push(e);
    }
  clearTimeout(watchdog);
  if (errs.length && !error) {
    process.exitCode = 1;
    console.error('Witness fixture cleanup failed', (errs[0] as CodedError)?.message);
  }
}
