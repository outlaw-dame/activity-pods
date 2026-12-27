'use strict';

// The internal ATProto signing actions hold a Pod's commit and rotation keys.
// They must sign only what the binding authorises: an unsigned v3 commit for
// the bound DID (not arbitrary bytes), and exactly the pending binding's PLC
// genesis operation (not any operation, and no rotation for a DID that exists).

const crypto = require('crypto');
const signingSchema = require('../services/signing.service.mts').SigningService;
const { AtprotoPlcBuilderService: builder } = require('../services/core/atproto-plc-builder.service.mts');

const TOKEN = 'b'.repeat(64);
const ACCOUNT = 'http://localhost:3000/alice';
const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const HANDLE = 'alice.example.org';
const PDS = 'https://pds.example.org';
const AUTH_META = { $headers: { authorization: `Bearer ${TOKEN}` } };

// ---------------------------------------------------------------------------
// Minimal canonical DAG-CBOR writer for the fixtures (independent of the code
// under test).
// ---------------------------------------------------------------------------
class Link {
  declare bytes: Buffer;

  constructor(bytes: Buffer) {
    this.bytes = bytes;
  }
}
function head(major: number, len: number) {
  if (len < 24) return Buffer.from([(major << 5) | len]);
  if (len < 256) return Buffer.from([(major << 5) | 24, len]);
  const out = Buffer.alloc(3);
  out[0] = (major << 5) | 25;
  out.writeUInt16BE(len, 1);
  return out;
}
type CborValue = null | number | string | Link | CborValue[] | { [key: string]: CborValue };
function cbor(value: CborValue): Buffer {
  if (value === null) return Buffer.from([0xf6]);
  if (typeof value === 'number') return head(0, value);
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([head(3, bytes.length), bytes]);
  }
  if (value instanceof Link) {
    const bytes = Buffer.concat([Buffer.from([0]), value.bytes]);
    return Buffer.concat([Buffer.from([0xd8, 42]), head(2, bytes.length), bytes]);
  }
  if (Array.isArray(value)) return Buffer.concat([head(4, value.length), ...value.map(cbor)]);
  const keys = Object.keys(value).sort((a, b) => a.length - b.length || (a < b ? -1 : a > b ? 1 : 0));
  return Buffer.concat([head(5, keys.length), ...keys.flatMap(key => [cbor(key), cbor(value[key]!)])]);
}
const cid = (seed: string) =>
  new Link(Buffer.concat([Buffer.from([0x01, 0x71, 0x12, 0x20]), crypto.createHash('sha256').update(seed).digest()]));

// ---------------------------------------------------------------------------

function makeKey() {
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  return {
    privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' })
  };
}
const commitKey = makeKey();
const rotationKey = makeKey();

function makeService() {
  return { settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } }, ...signingSchema.methods };
}

/** An identity binding, as identitybindings.getByCanonicalAccountId returns it. */
interface Binding {
  canonicalAccountId: string;
  webId: string;
  atprotoSource: string;
  atprotoManaged: boolean;
  atSigningKeyRef: string;
  atRotationKeyRef: string;
  atprotoDid?: string | undefined;
  atprotoHandle?: string;
  atprotoPdsUrl?: string;
  status?: string;
}

function makeCall(binding: Binding, keyReads: string[]) {
  return async (action: string, input: { keyRef: string }) => {
    if (action === 'identitybindings.getByCanonicalAccountId') return binding;
    if (action === 'keys.getAtprotoKeyPair') {
      keyReads.push(input.keyRef);
      return input.keyRef === 'commit-key' ? commitKey : rotationKey;
    }
    throw new Error(`unexpected call ${action}`);
  };
}

function callSigning(action: string, params: Record<string, unknown>, binding: Binding, keyReads: string[] = []) {
  const handler = signingSchema.actions[action].handler;
  return handler.call(makeService(), { params, meta: AUTH_META, call: makeCall(binding, keyReads) });
}

function verifies(publicKeyPem: string, bytes: Buffer, signatureBase64Url: string) {
  return crypto.verify(
    'sha256',
    bytes,
    { key: publicKeyPem, dsaEncoding: 'ieee-p1363' },
    Buffer.from(signatureBase64Url, 'base64url')
  );
}

const baseBinding: Binding = {
  canonicalAccountId: ACCOUNT,
  webId: ACCOUNT,
  atprotoSource: 'local',
  atprotoManaged: true,
  atSigningKeyRef: 'commit-key',
  atRotationKeyRef: 'rotation-key'
};
const activeBinding = { ...baseBinding, atprotoDid: DID, atprotoHandle: HANDLE, atprotoPdsUrl: PDS, status: 'active' };
const pendingBinding = { ...baseBinding, atprotoHandle: HANDLE, atprotoPdsUrl: PDS, status: 'pending-plc' };

const REV = '3lbcdefghijk2';
function commitBytes(overrides: Record<string, CborValue> = {}) {
  return cbor({ did: DID, version: 3, data: cid('mst'), rev: REV, prev: null, ...overrides });
}
function signCommit(
  bytes: Buffer,
  {
    binding = activeBinding,
    did = DID,
    rev = REV,
    keyReads
  }: { binding?: Binding; did?: string; rev?: string; keyReads?: string[] } = {}
) {
  return callSigning(
    'signAtprotoCommit',
    { canonicalAccountId: ACCOUNT, did, rev, unsignedCommitBytesBase64: bytes.toString('base64') },
    binding,
    keyReads
  );
}

describe('signing.signAtprotoCommit signs only a commit for the bound DID', () => {
  test('signs an unsigned DAG-CBOR v3 commit for the bound DID and revision', async () => {
    for (const bytes of [commitBytes(), commitBytes({ prev: cid('previous') })]) {
      const result = await signCommit(bytes);
      expect(result).toMatchObject({ did: DID, keyId: `${DID}#atproto`, algorithm: 'k256' });
      expect(verifies(commitKey.publicKeyPem, bytes, result.signatureBase64Url)).toBe(true);
    }
  });

  test("signs the sidecar mock builder's JSON commit skeleton where mock identities exist", async () => {
    // Mock identities exist only where real PLC submission (on by default) is switched off.
    const before = process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION;
    process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION = 'false';
    try {
      const bytes = Buffer.from(
        JSON.stringify({ did: DID, version: 3, data: 'bafyreimockrootcid1', rev: '2', prev: null })
      );
      const result = await signCommit(bytes, { rev: '2' });
      expect(verifies(commitKey.publicKeyPem, bytes, result.signatureBase64Url)).toBe(true);
    } finally {
      if (before === undefined) delete process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION;
      else process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION = before;
    }
  });

  test('refuses the mock JSON commit while real PLC submission is on (the default)', async () => {
    const bytes = Buffer.from(
      JSON.stringify({ did: DID, version: 3, data: 'bafyreimockrootcid1', rev: '2', prev: null })
    );
    await expect(signCommit(bytes, { rev: '2' })).rejects.toMatchObject({ code: 400 });
  });

  test('refuses the mock JSON commit in production', async () => {
    const before = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      const bytes = Buffer.from(
        JSON.stringify({ did: DID, version: 3, data: 'bafyreimockrootcid1', rev: '2', prev: null })
      );
      await expect(signCommit(bytes, { rev: '2' })).rejects.toMatchObject({ code: 400 });
    } finally {
      process.env.NODE_ENV = before;
    }
  });

  test.each([
    ['arbitrary bytes', crypto.randomBytes(48)],
    ['an arbitrary JSON document', Buffer.from(JSON.stringify({ did: DID, rev: REV, dataRoot: 'bafy' }))],
    ['a commit for another DID', commitBytes({ did: 'did:plc:zzzzzzzzzzzzzzzzzzzzzzzz' })],
    ['a commit for another revision', commitBytes({ rev: '3lbcdefghijk3' })],
    ['a commit of another version', commitBytes({ version: 2 })],
    ['a signed commit', cbor({ did: DID, version: 3, data: cid('mst'), rev: REV, prev: null, sig: 'x' })],
    ['a commit whose data is not a link', commitBytes({ data: 'bafy' })],
    ['a PLC operation', cbor({ type: 'plc_operation', prev: null })]
  ])('refuses %s without reading the private key', async (_label, bytes) => {
    const keyReads: string[] = [];
    await expect(signCommit(bytes, { keyReads })).rejects.toMatchObject({ code: 400, type: 'INVALID_INPUT' });
    expect(keyReads).toEqual([]);
  });

  test.each([
    ['a suspended identity', { ...activeBinding, status: 'suspended' }, 403],
    ['a pending identity', { ...activeBinding, status: 'pending-plc' }, 403],
    ['an external identity', { ...activeBinding, atprotoSource: 'external', atprotoManaged: false }, 403],
    ['another account', { ...activeBinding, canonicalAccountId: 'http://localhost:3000/bob' }, 403],
    ['a binding without a DID', { ...activeBinding, atprotoDid: undefined }, 400]
  ])('refuses to sign for %s', async (_label, binding, code) => {
    const keyReads: string[] = [];
    await expect(signCommit(commitBytes(), { binding, keyReads })).rejects.toMatchObject({ code });
    expect(keyReads).toEqual([]);
  });
});

describe('signing.signAtprotoPlcOp signs only the pending genesis operation', () => {
  async function multibase(purpose: string) {
    const result = await callSigning('getAtprotoPublicKey', { canonicalAccountId: ACCOUNT, purpose }, pendingBinding);
    return result.publicKeyMultibase;
  }

  async function genesis(overrides: Record<string, CborValue> = {}) {
    return {
      type: 'plc_operation',
      rotationKeys: [`did:key:${await multibase('rotation')}`],
      verificationMethods: { atproto: `did:key:${await multibase('commit')}` },
      alsoKnownAs: [`at://${HANDLE}`],
      services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: PDS } },
      prev: null,
      ...overrides
    };
  }

  function signPlc(
    bytes: Buffer,
    { binding = pendingBinding, did = 'did:plc:pending' }: { binding?: Binding; did?: string } = {}
  ) {
    return callSigning(
      'signAtprotoPlcOp',
      { canonicalAccountId: ACCOUNT, did, operationBytesBase64: bytes.toString('base64') },
      binding
    );
  }

  function buildWithBuilder(
    binding: Binding,
    { handle = HANDLE, pdsEndpoint = PDS }: { handle?: string; pdsEndpoint?: string } = {}
  ) {
    return builder.actions.buildAndSign.handler.call(
      { _signingCallMeta: () => ({ meta: AUTH_META }) },
      {
        params: { canonicalAccountId: ACCOUNT, handle, pdsEndpoint },
        call: (action: string, params: Record<string, unknown>) =>
          callSigning(action.replace('signing.', ''), params, binding)
      }
    );
  }

  test("signs the provider PLC builder's genesis operation for the pending binding", async () => {
    const built = await buildWithBuilder(pendingBinding);
    const unsigned = Buffer.from(built.unsignedOpCborBase64, 'base64');
    expect(verifies(rotationKey.publicKeyPem, unsigned, built.signedOp.sig)).toBe(true);
    expect(unsigned.equals(cbor(await genesis()))).toBe(true);
  });

  test.each([
    ['arbitrary bytes', async () => crypto.randomBytes(64)],
    ['a JSON operation', async () => Buffer.from(JSON.stringify(await genesis()))],
    ['an operation with another rotation key', async () => cbor(await genesis({ rotationKeys: ['did:key:zQ3sh'] }))],
    [
      'an operation adding a rotation key',
      async () => {
        const op = await genesis();
        return cbor({ ...op, rotationKeys: [...op.rotationKeys, 'did:key:zQ3shattacker'] });
      }
    ],
    ['an operation for another handle', async () => cbor(await genesis({ alsoKnownAs: ['at://mallory.example.org'] }))],
    [
      'an operation for another PDS',
      async () =>
        cbor(
          await genesis({
            services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://evil.example' } }
          })
        )
    ],
    ['an update operation', async () => cbor(await genesis({ prev: 'bafyreiprevious' }))]
  ])('refuses %s', async (_label, makeBytes) => {
    await expect(signPlc(await makeBytes())).rejects.toMatchObject({
      code: 403,
      type: 'PLC_TRANSITION_NOT_AUTHORIZED'
    });
  });

  test('refuses the builder when asked for another handle than the pending binding holds', async () => {
    await expect(buildWithBuilder(pendingBinding, { handle: 'mallory.example.org' })).rejects.toMatchObject({
      type: 'PLC_TRANSITION_NOT_AUTHORIZED'
    });
  });

  test('refuses any PLC operation for an identity that already has a DID', async () => {
    const op = cbor(await genesis());
    await expect(signPlc(op, { binding: activeBinding, did: DID })).rejects.toMatchObject({
      code: 409,
      type: 'PLC_TRANSITION_NOT_AUTHORIZED'
    });
  });

  test('refuses a genesis without the pending DID sentinel, or for a binding that is not pending', async () => {
    const op = cbor(await genesis());
    await expect(signPlc(op, { did: 'did:plc:chosenbycaller' })).rejects.toMatchObject({ code: 400 });
    await expect(signPlc(op, { binding: { ...pendingBinding, status: 'suspended' } })).rejects.toMatchObject({
      code: 403
    });
    await expect(
      signPlc(op, { binding: { ...pendingBinding, atprotoSource: 'external', atprotoManaged: false } })
    ).rejects.toMatchObject({ code: 403 });
  });
});
