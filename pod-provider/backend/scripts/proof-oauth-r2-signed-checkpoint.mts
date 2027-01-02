import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Buffer } from 'node:buffer';
import { createR2ReceiptArchive } from '../candidates/oauth-r2-receipt-archive.mjs';
import {
  createDisposableR2CheckpointAuthority,
  encodeSignedEpochCheckpoint
} from '../candidates/oauth-r2-signed-checkpoint.mjs';
interface S3Input {
  Key: string;
  Body?: Buffer | string;
}
interface S3Command {
  input: S3Input;
  type: string;
}
interface Epoch {
  key: string;
  bytes: Buffer;
}
/** The signed checkpoint the independent authority serves: a canonical body and its signature. */
interface SignedCheckpoint {
  body: Buffer;
  signature: Buffer;
  [field: string]: unknown;
}
// The candidates are untyped JavaScript; these are the parts of their APIs the proof uses.
interface R2Archive {
  putAndVerify(epoch: Epoch): Promise<unknown>;
  readCertifiedLatestEpoch(input: { owner: string; clientId: string; authority: unknown }): Promise<Buffer>;
}
interface CheckpointAuthority {
  releaseAccepted: boolean;
}
type CreateArchive = (options: Record<string, unknown>) => R2Archive;
type CreateAuthority = (options: Record<string, unknown>) => CheckpointAuthority;
type Fixture = ReturnType<typeof fixture>;
type CodedError = { code?: string } | null | undefined;

process.env.NODE_ENV = 'test';
process.env.PAPER_OAUTH_R2_DISPOSABLE = 'confirmed';
const owner = 'https://paper.example/users/alice';
const clientId = 'https://client.example/oidc';
const subject = crypto
  .createHash('sha256')
  .update('paper:witness:subject:v1\0' + owner + '\0' + clientId)
  .digest('hex');
const keys = crypto.generateKeyPairSync('ed25519');
const other = crypto.generateKeyPairSync('ed25519');
const authorityId = 'independent-witness-one';
const rules = [
  { id: 'paper', enabled: true, prefix: 'paper/oauth-witness/', condition: { type: 'Age', maxAgeSeconds: 2592000 } }
];
const commands = Object.fromEntries(
  ['PutObjectCommand', 'HeadObjectCommand', 'GetObjectCommand', 'ListObjectsV2Command'].map(n => [
    n,
    class {
      declare type: string;
      declare input: S3Input;
      constructor(input: S3Input) {
        this.type = n;
        this.input = input;
      }
    }
  ])
);
const buildEpoch = (n: number): Epoch => {
  const key = 'paper/oauth-witness/epochs/v1/' + subject + '/' + String(n).padStart(19, '0');
  const bytes = Buffer.from(
    JSON.stringify({
      kind: 'paper.witness.epoch.v1',
      subject,
      revision: String(n),
      operationId: '11111111-1111-4111-8111-111111111111',
      eventSha256: crypto
        .createHash('sha256')
        .update('event-' + n)
        .digest('hex')
    })
  );
  return { key, bytes };
};
const signed = (e: Epoch, privateKey = keys.privateKey): SignedCheckpoint =>
  encodeSignedEpochCheckpoint({
    authority: authorityId,
    subject,
    revision: JSON.parse(e.bytes as unknown as string).revision,
    sha256: crypto.createHash('sha256').update(e.bytes).digest('hex'),
    privateKey
  });
function fixture() {
  const objects = new Map<string, Buffer>(),
    calls: string[] = [];
  const writer = {
    async send(c: S3Command) {
      calls.push(c.type);
      if (c.type !== 'PutObjectCommand' || objects.has(c.input.Key)) throw Error('denied');
      objects.set(c.input.Key, Buffer.from(c.input.Body as Buffer));
      return {};
    }
  };
  const reader = {
    async send(c: S3Command) {
      calls.push(c.type);
      if (c.type === 'HeadObjectCommand') {
        if (!objects.has(c.input.Key)) throw Error('missing');
        return { ContentLength: objects.get(c.input.Key)!.length };
      }
      if (c.type === 'GetObjectCommand') {
        if (!objects.has(c.input.Key)) throw Error('missing');
        return { Body: Buffer.from(objects.get(c.input.Key)!) };
      }
      // Never allow a history scan on this admission path.
      if (c.type === 'ListObjectsV2Command') throw Error('history scan forbidden');
      throw Error('unexpected command');
    }
  };
  const archive = (createR2ReceiptArchive as CreateArchive)({
    writer,
    reader,
    commands,
    bucket: 'paper-witness-disposable-tests',
    accountId: 'a'.repeat(32),
    getLockRules: async () => ({ rules }),
    fixtureOnly: true
  });
  let response: SignedCheckpoint | null = null,
    reads = 0,
    updateAfterFirst: SignedCheckpoint | null = null;
  const authority = (createDisposableR2CheckpointAuthority as CreateAuthority)({
    authority: authorityId,
    trustedPublicKey: keys.publicKey,
    readHead: async () => {
      reads++;
      if (reads === 2 && updateAfterFirst) response = updateAfterFirst;
      return response;
    },
    fixtureOnly: true
  });
  return {
    objects,
    calls,
    archive,
    authority,
    reads: () => reads,
    setHead: (v: SignedCheckpoint | null) => {
      response = v;
    },
    advanceAtSecond: (v: SignedCheckpoint) => {
      updateAfterFirst = v;
    }
  };
}
const params = (f: Fixture) => ({ owner, clientId, authority: f.authority });
async function denied(fn: () => Promise<unknown>, code: string) {
  await assert.rejects(fn, (e: CodedError) => e?.code === code);
}
test('actual pinned Ed25519 identity and exact canonical detached signature', async () => {
  const f = fixture(),
    e = buildEpoch(1);
  await f.archive.putAndVerify(e);
  f.setHead(signed(e));
  const bytes = await f.archive.readCertifiedLatestEpoch(params(f));
  assert.deepEqual(bytes, e.bytes);
  assert.equal(f.reads(), 2);
  assert.equal(f.calls.includes('ListObjectsV2Command'), false);
  assert.equal(f.calls.filter(x => x === 'HeadObjectCommand').length, 2);
});
test('restored old R2 record rejected by externally signed latest epoch', async () => {
  const f = fixture(),
    a = buildEpoch(1),
    b = buildEpoch(2);
  await f.archive.putAndVerify(a);
  f.setHead(signed(b));
  await denied(() => f.archive.readCertifiedLatestEpoch(params(f)), 'R2_RECEIPT_HEAD_UNAVAILABLE');
});
test('authority advances during R2 read: stale generation is rejected', async () => {
  const f = fixture(),
    a = buildEpoch(1),
    b = buildEpoch(2);
  await f.archive.putAndVerify(a);
  f.setHead(signed(a));
  f.advanceAtSecond(signed(b));
  await denied(() => f.archive.readCertifiedLatestEpoch(params(f)), 'R2_CERT_CONCURRENT_ADVANCE');
});
test('missing/forged/malformed certificate and wrong authority deny', async () => {
  const e = buildEpoch(1);
  for (const [response, code] of [
    [null, 'R2_CERT_FORMAT_INVALID'],
    [signed(e, other.privateKey), 'R2_CERT_SIGNATURE_INVALID'],
    [{ ...signed(e), signature: Buffer.alloc(64) }, 'R2_CERT_SIGNATURE_INVALID'],
    [{ ...signed(e), body: Buffer.concat([signed(e).body, Buffer.from(' ')]) }, 'R2_CERT_SCOPE_INVALID'],
    [
      signed({ ...e, bytes: Buffer.from(e.bytes.toString().replace(subject, 'f'.repeat(64))) }),
      'R2_CERT_RECEIPT_MISMATCH'
    ]
  ] as [SignedCheckpoint | null, string][]) {
    const f = fixture();
    await f.archive.putAndVerify(e);
    f.setHead(response);
    await denied(() => f.archive.readCertifiedLatestEpoch(params(f)), code);
  }
});
test('different audience owner or client cannot reuse a signed checkpoint', async () => {
  const f = fixture(),
    e = buildEpoch(1);
  await f.archive.putAndVerify(e);
  f.setHead(signed(e));
  await denied(
    () =>
      f.archive.readCertifiedLatestEpoch({
        owner: 'https://paper.example/users/mallory',
        clientId,
        authority: f.authority
      }),
    'R2_CERT_SCOPE_INVALID'
  );
});
test('unbranded caller-supplied readVerified cannot spoof authority', async () => {
  const f = fixture(),
    e = buildEpoch(1);
  await f.archive.putAndVerify(e);
  await denied(
    () =>
      f.archive.readCertifiedLatestEpoch({
        owner,
        clientId,
        authority: {
          readVerified: async () => ({
            subject,
            revision: '1',
            sha256: 'f'.repeat(64)
          })
        }
      }),
    'R2_CERT_AUTHORITY_REQUIRED'
  );
});
test('explicit test gate refuses production signer/reader', () => {
  const f = fixture();
  assert.equal(f.authority.releaseAccepted, false);
  assert.throws(
    () =>
      (createDisposableR2CheckpointAuthority as CreateAuthority)({
        authority: authorityId,
        trustedPublicKey: keys.publicKey,
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- never called: the constructor refuses first
        readHead: () => {},
        fixtureOnly: false
      }),
    (e: CodedError) => e?.code === 'R2_CERT_NOT_RELEASED'
  );
});
test('cannot accept signer from arbitrary runtime or invalid key algorithms', () => {
  assert.throws(
    () =>
      (createDisposableR2CheckpointAuthority as CreateAuthority)({
        authority: authorityId,
        trustedPublicKey: 'unsafe key',
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- never called: the constructor refuses first
        readHead: () => {},
        fixtureOnly: true
      }),
    (e: CodedError) => e?.code === 'R2_CERT_KEY_INVALID'
  );
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  assert.throws(
    () =>
      (createDisposableR2CheckpointAuthority as CreateAuthority)({
        authority: authorityId,
        trustedPublicKey: rsa.publicKey,
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- never called: the constructor refuses first
        readHead: () => {},
        fixtureOnly: true
      }),
    (e: CodedError) => e?.code === 'R2_CERT_CONFIG_INVALID'
  );
});
