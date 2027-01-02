// services/signing.service.mts
// ActivityPods Signing Service - Formal Contract Implementation
// Implements signing.signHttpRequestsBatch as per Fediverse interop baseline (Cavage-style HTTP Signatures), and,
// for a request that asks with signatureFormat: 'rfc9421', RFC 9421 HTTP Message Signatures (Signature-Input +
// Signature, label sig1) with an RFC 9530 Content-Digest. The caller (the sidecar) chooses per remote host; a
// request that names no format is signed draft-cavage, as before. Off switch: ACTIVITYPODS_RFC9421_OUTBOUND=false
// signs every request draft-cavage, and the result's signatureFormat says so.
import { createRequire } from 'node:module';
import crypto from 'crypto';
import { URL } from 'url';
import moleculer from 'moleculer';
import { isEnabled as isActorBindingEnabled, signedBodyRefusalReason } from '../lib/actor-binding.mts';
import {
  INTERNAL_TOKEN_ENV_NAMES,
  assertUsableInternalTokens,
  internalTokenMatches,
  readInternalToken
} from '../lib/internal-bearer-token.mts';
import {
  assertRetirementCaller,
  assertStagingDidRetirementReleased,
  hostedPdsEndpoint
} from '../lib/atproto-staging-did-retirement.mts';
import {
  assertAuthorizedPlcGenesis,
  assertAuthorizedPlcTombstone,
  assertAuthorizedPlcUpdate,
  assertCommitForBinding,
  buildServiceAuthSigningInput,
  decodeCanonicalBase64,
  PLC_UPDATE_TRANSITIONS,
  serviceAuthAudiences,
  buildSpaceCredentialSigningInput,
  buildSpaceDelegationSigningInput
} from '../lib/atproto-signing-policy.mts';
import type { PlcUpdateTransition } from '../lib/atproto-signing-policy.mts';
import { SPACE_MAC_PROFILES, SpaceMacRequestError, spaceMacHeaders } from '../lib/atproto-space-mac.mts';
import type { SpaceMacCommit, SpaceMacProfile } from '../lib/atproto-space-mac.mts';
import { MOVING_IN_STATUS } from '../lib/atproto-move-in.mts';
import { validatePlcAuditLog } from '../lib/atproto-plc-log.mts';
import type { PlcLogState } from '../lib/atproto-plc-log.mts';
import { fetchPlcAuditLog } from '../utils/atproto-plc-submission.mts';
import { PasswordVerifyLimiter, verifyInternalPassword } from '../lib/internal-password-verify.mts';
import { callRepo, hasRepoService } from '../lib/atproto-repo/repo-router.mts';
import type { RepoCaller, RouterBroker } from '../lib/atproto-repo/repo-router.mts';
import { allowMockAtprotoIdentity, resolvePlcDirectory } from '../utils/atproto-plc-directory-policy.mts';
import { mainKeyIdFor } from '../utils/activitypub-main-key.mts';
import {
  LdSignatureError,
  createContextLoader,
  isLdSigningEnabled,
  ldSignableRefusalReason,
  signRsaSignature2017
} from '../lib/ld-signature.mts';
import type { DocumentLoader } from '../lib/ld-signature.mts';
import { signStoredPublicRootCreateProof } from '../lib/activitypub-stored-create-proof.mts';
import type { StoredPublicCreateProofResult } from '../lib/activitypub-stored-create-proof.mts';
import { qualifyRootCreateAdmission, readRootCreateAdmission } from '../lib/activitypub-root-admission-receipt.mts';
import type { RootAdmissionResult } from '../lib/activitypub-root-admission-receipt.mts';

// dotenv-flow is CommonJS. None of the modules imported above reads the environment when it loads; the settings
// below do, so .env* is loaded before them.
const require = createRequire(import.meta.url);
require('dotenv-flow').config();

const {
  Errors: { MoleculerError }
} = moleculer;

// The signing API accepts only ACTIVITYPODS_TOKEN, the sidecar -> ActivityPods
// credential. SIDECAR_TOKEN authenticates the opposite direction (ActivityPods
// -> sidecar) and is no longer accepted here.
const SIGNING_TOKEN_ENV_NAMES = ['ACTIVITYPODS_TOKEN'];
const IMF_FIXDATE_RE =
  /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT$/;

// ============================================================================
// Types
// ============================================================================

/** Request headers, as the API gateway passes them on in ctx.meta.$headers. */
type RequestHeaders = Record<string, string | string[] | undefined>;
/** The metadata of a call to the signing actions. */
interface SigningMeta extends Record<string, unknown> {
  $headers?: RequestHeaders;
  $statusCode?: number;
}
/** The parts of a Moleculer Context the actions and the methods use. */
interface SigningContext<P = Record<string, unknown>> {
  params: P;
  meta: SigningMeta;
  call: <T = unknown>(
    action: string,
    params?: Record<string, unknown>,
    opts?: { meta?: Record<string, unknown> }
  ) => Promise<T>;
}
/** An ATProto (secp256k1) key pair, as keys.getAtprotoKeyPair returns it. */
interface AtprotoKeyPair {
  keyRef?: string;
  privateKeyPem?: string;
  privateKey?: string;
  publicKeyPem?: string;
  publicKey?: string;
  publicKeyMultibase?: string;
}
/** An RSA key pair, as keys.getOrCreateWebIdKeys returns it. */
interface RsaKeyPair {
  owner?: unknown;
  controller?: unknown;
  privateKeyPem?: unknown;
  'rdfs:seeAlso'?: unknown;
}
/** The fields of an identity binding the actions read. */
interface IdentityBinding {
  canonicalAccountId?: string;
  webId?: string | null;
  atprotoDid?: string | null;
  atprotoHandle?: string | null;
  atSigningKeyRef?: string | null;
  atRotationKeyRef?: string | null;
  atKemKeyRef?: string | null;
  atprotoSource?: unknown;
  atprotoManaged?: unknown;
  repoInitialized?: unknown;
  repoProjectionFence?: unknown;
  status?: string | null;
}
/** A local account, as auth.account.findByWebId returns it. */
interface LocalAccount {
  webId?: unknown;
  username?: unknown;
}
/** A resource with an id. */
type Resource = Record<string, unknown>;
/** One request of a signHttpRequestsBatch batch. */
interface SignRequest {
  requestId?: unknown;
  actorUri?: string;
  method?: unknown;
  profile?: string;
  target?: { host?: unknown; path?: unknown; query?: unknown; scheme?: unknown };
  /** 'rfc9421' or 'cavage'; absent means 'cavage'. */
  signatureFormat?: unknown;
  headers?: { date?: string; contentType?: string };
  digest?: { mode?: string; value?: string; bodyHashSha256Base64?: string };
  body?: { bytes?: unknown; encoding?: unknown };
}
/** A signing profile (settings.profiles). */
interface SigningProfile {
  algorithm: string;
  signedHeaders: string[];
  requireDigest: boolean;
  signContentType: boolean;
}
/** A refusal of one batch request. */
interface SignError {
  requestId: unknown;
  ok: false;
  error: { code: string; message: string; retryable: boolean };
}
/** A refusal by one of the checks. */
interface CheckFailure {
  ok: false;
  error: string;
  message: string;
  retryable: boolean;
}
type ActorAuthority = { ok: true; account: LocalAccount; actor: Resource } | CheckFailure;
type SigningMaterial = { ok: true; keyId: string; privateKeyPem: string } | CheckFailure;
/** The parts of the broker the service uses. */
type SigningBroker = RouterBroker &
  RepoCaller & {
    call: (action: string, params?: Record<string, unknown>) => Promise<unknown>;
  };
type SigningMethods = (typeof SigningService)['methods'];
/** The parts of the service the lifecycle handlers, the actions and the methods use. */
interface SigningThis extends SigningMethods {
  settings: (typeof SigningService)['settings'];
  logger: {
    info: (message: string) => void;
    warn: (message: string, meta?: Record<string, unknown>) => void;
  };
  broker: SigningBroker;
  passwordVerifyLimiter?: PasswordVerifyLimiter;
}

// ============================================================================
// Utility Functions
// ============================================================================

const RSA_KEY_TYPE = 'https://www.w3.org/ns/auth/rsa#RSAKey';

function toHttpDate(d = new Date()) {
  return d.toUTCString(); // IMF-fixdate format
}

function assertHost(host: unknown): host is string {
  if (!host || typeof host !== 'string') return false;
  if (host.includes('://')) return false;
  if (host.includes('/')) return false;
  if (/\s/.test(host)) return false;
  return true;
}

function assertPath(path: unknown): path is string {
  return typeof path === 'string' && path.startsWith('/');
}

function sha256Base64(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('base64');
}

function normalizeMethod(m: unknown): string {
  return String(m || '').toUpperCase();
}

function buildRequestTarget(method: string, path: string, query: unknown): string {
  const q = query ? String(query) : '';
  const qp = q ? (q.startsWith('?') ? q : `?${q}`) : '';
  return `${method.toLowerCase()} ${path}${qp}`;
}

/**
 * True when dateString is a canonical IMF-fixdate within maxClockSkewSeconds
 * of now. An unparseable or non-canonical date is refused.
 */
function isDateWithinSkew(dateString: unknown, maxClockSkewSeconds: unknown, nowMs = Date.now()): boolean {
  if (typeof dateString !== 'string' || !IMF_FIXDATE_RE.test(dateString)) return false;
  const maxSkewSeconds = Number(maxClockSkewSeconds);
  if (!Number.isFinite(maxSkewSeconds) || maxSkewSeconds < 0) return false;
  const parsedMs = Date.parse(dateString);
  if (!Number.isFinite(parsedMs)) return false;
  if (new Date(parsedMs).toUTCString() !== dateString) return false;
  return Math.abs(nowMs - parsedMs) <= maxSkewSeconds * 1000;
}

function asArray(value: unknown): unknown[] {
  if (value == null) return [];
  return Array.isArray(value) ? value : [value];
}

function getResourceId(resource: unknown): unknown {
  if (!resource || typeof resource !== 'object') return null;
  return (resource as Resource).id || (resource as Resource)['@id'] || null;
}

function isSafeHttpUrl(value: unknown): value is string {
  if (!value || typeof value !== 'string') return false;
  try {
    const parsed = new URL(value);
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

/**
 * Build the Cavage-style signing string from covered headers.
 * Header names MUST be lowercase; order MUST match headers="..." parameter.
 */
function buildSigningString(
  {
    requestTarget,
    host,
    date,
    digest,
    contentType
  }: { requestTarget: string; host: string; date: string; digest: string | null; contentType: string },
  signedHeaders: string[]
): string {
  const lines: string[] = [];
  for (const h of signedHeaders) {
    const hl = h.toLowerCase();
    if (hl === '(request-target)') lines.push(`(request-target): ${requestTarget}`);
    else if (hl === 'host') lines.push(`host: ${host}`);
    else if (hl === 'date') lines.push(`date: ${date}`);
    else if (hl === 'digest') lines.push(`digest: ${digest}`);
    else if (hl === 'content-type') lines.push(`content-type: ${contentType}`);
    else {
      // Fail closed: don't sign unknown headers by accident
      throw new Error(`PROFILE_INVALID: unsupported signed header: ${h}`);
    }
  }
  return lines.join('\n');
}

// ----------------------------------------------------------------------------
// RFC 9421 HTTP Message Signatures (outbound)
// ----------------------------------------------------------------------------

export type HttpSignatureFormat = 'rfc9421' | 'cavage';
export const RFC9421_OUTBOUND_ENV = 'ACTIVITYPODS_RFC9421_OUTBOUND';
const RFC9421_LABEL = 'sig1';
const RFC9421_ALGORITHM = 'rsa-v1_5-sha256';

/** On unless ACTIVITYPODS_RFC9421_OUTBOUND=false. Read per request so the switch needs no restart in tests. */
export function isRfc9421OutboundEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env[RFC9421_OUTBOUND_ENV] !== 'false';
}

/** An RFC 8941 sf-string may hold printable ASCII only; '"' and '\\' would need escaping, so they are refused. */
function isPlainSfString(value: string): boolean {
  return /^[\x20-\x7e]*$/u.test(value) && !value.includes('"') && !value.includes('\\');
}

/**
 * The "@target-uri" of a request, as the receiving server rebuilds it from the request line and Host
 * (Mastodon, Fedify and the Pod's own verifier all use the absolute URL). Null when the parts do not make
 * exactly that URL (a host the URL parser would rewrite, credentials, a fragment).
 */
function rfc9421TargetUri(scheme: string, host: string, path: string, query: unknown): string | null {
  const q = query ? String(query) : '';
  const qp = q ? (q.startsWith('?') ? q : `?${q}`) : '';
  let url: URL;
  try {
    url = new URL(`${scheme}://${host}${path}${qp}`);
  } catch {
    return null;
  }
  if (url.username || url.password || url.hash) return null;
  if (url.host !== host.toLowerCase()) {
    // new URL drops a default port; the Host header an HTTP client sends drops it too, so that is the same request.
    const defaultPort = scheme === 'https' ? ':443' : ':80';
    if (`${url.host}${defaultPort}` !== host.toLowerCase()) return null;
  }
  const href = url.href;
  return /[\r\n]/u.test(href) ? null : href;
}

/**
 * Sign one request under RFC 9421 the way Mastodon 4.5+ and Fedify sign and verify it: components
 * "@method" "@target-uri", plus "content-digest" when the request has a body, with created, keyid and alg
 * parameters, label sig1, RSASSA-PKCS1-v1_5 SHA-256.
 */
function signRfc9421(
  privateKeyPem: string,
  {
    method,
    targetUri,
    contentDigest,
    keyId,
    created
  }: { method: string; targetUri: string; contentDigest: string | null; keyId: string; created: number }
): { signatureInput: string; signature: string; components: string[] } {
  const components = ['@method', '@target-uri', ...(contentDigest ? ['content-digest'] : [])];
  const signatureParams =
    `(${components.map(name => `"${name}"`).join(' ')})` +
    `;created=${created};keyid="${keyId}";alg="${RFC9421_ALGORITHM}"`;
  const lines = [`"@method": ${method}`, `"@target-uri": ${targetUri}`];
  if (contentDigest) lines.push(`"content-digest": ${contentDigest}`);
  lines.push(`"@signature-params": ${signatureParams}`);
  const signature = crypto
    .sign('sha256', Buffer.from(lines.join('\n'), 'utf8'), {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_PADDING
    })
    .toString('base64');
  return {
    signatureInput: `${RFC9421_LABEL}=${signatureParams}`,
    signature: `${RFC9421_LABEL}=:${signature}:`,
    components
  };
}

function signRsaSha256(privateKeyPem: string, signingString: string): string {
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(signingString);
  signer.end();
  return signer.sign(privateKeyPem, 'base64');
}

// ============================================================================
// secp256k1 (ATProto) Utilities
// ============================================================================

// secp256k1 group order n — used for low-S normalization (ATProto requirement)
const SECP256K1_N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');

// Multicodec varint prefix for secp256k1-pub (0xe7 = 231 in varint → [0xe7, 0x01])
const SECP256K1_MULTICODEC = Buffer.from([0xe7, 0x01]);

const BASE58_CHARS = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/**
 * Convert a DER-encoded ECDSA signature to compact (IEEE P1363) 64-byte format
 * and normalize s to low-S as required by ATProto.
 * DER layout: 0x30 <totalLen> 0x02 <rLen> <r…> 0x02 <sLen> <s…>
 */
function derToCompact(derBuf: Buffer): Buffer {
  let offset = 2; // skip 0x30 + total-length byte
  if (derBuf[offset++] !== 0x02) throw new Error('DER: expected 0x02 for r');
  const rLen = derBuf[offset++] as number;
  const rBytes = derBuf.slice(offset, offset + rLen);
  offset += rLen;
  if (derBuf[offset++] !== 0x02) throw new Error('DER: expected 0x02 for s');
  const sLen = derBuf[offset++] as number;
  const sBytes = derBuf.slice(offset, offset + sLen);

  // Normalize each scalar to exactly 32 bytes.
  // DER may prefix a 0x00 sign byte, which makes length 33.
  const to32 = (bytes: Buffer): Buffer => {
    if (bytes.length === 32) return Buffer.from(bytes);
    if (bytes.length > 32) return bytes.slice(bytes.length - 32);
    const out = Buffer.alloc(32);
    bytes.copy(out, 32 - bytes.length);
    return out;
  };
  const r = to32(rBytes);
  const s = to32(sBytes);

  // Low-S normalization: if s > n/2, replace with n - s
  const sInt = BigInt('0x' + s.toString('hex'));
  let finalS = s;
  if (sInt > SECP256K1_N >> 1n) {
    const lowS = SECP256K1_N - sInt;
    finalS = Buffer.from(lowS.toString(16).padStart(64, '0'), 'hex');
  }

  return Buffer.concat([r, finalS]);
}

/**
 * Encode a Buffer as base58 (Bitcoin alphabet, no checksum).
 */
function toBase58(buf: Buffer): string {
  if (buf.length === 0) return '';
  let num = BigInt('0x' + buf.toString('hex'));
  let result = '';
  while (num > 0n) {
    result = BASE58_CHARS[Number(num % 58n)] + result;
    num /= 58n;
  }
  for (let i = 0; i < buf.length && buf[i] === 0; i++) {
    result = '1' + result;
  }
  return result;
}

/**
 * Encode a secp256k1 compressed public key (33 bytes) as multibase base58btc.
 * Format: 'z' + base58( [0xe7, 0x01] + compressedKey )
 * This is the did:key / ATProto standard for secp256k1 public keys.
 */
function secp256k1PubkeyToMultibase(compressedKeyBytes: Buffer): string {
  return 'z' + toBase58(Buffer.concat([SECP256K1_MULTICODEC, compressedKeyBytes]));
}

/**
 * Given a PEM-encoded EC public key, return the 33-byte compressed point.
 * Node exports SPKI DER with an uncompressed 65-byte point (0x04 x y).
 * Compression: prefix 0x02 (y even) or 0x03 (y odd) + x.
 */
function getCompressedPublicKey(publicKeyPem: string): Buffer {
  const pubKey = crypto.createPublicKey(publicKeyPem);
  const der = pubKey.export({ type: 'spki', format: 'der' });
  // Last 65 bytes of SPKI DER for an uncompressed EC point are 0x04 + x(32) + y(32)
  const raw = der.slice(-65);
  if (raw[0] !== 0x04) throw new Error('Expected uncompressed EC point (0x04 prefix)');
  const x = raw.slice(1, 33);
  const y = raw.slice(33, 65);
  const prefix = ((y[31] as number) & 1) === 0 ? 0x02 : 0x03;
  return Buffer.concat([Buffer.from([prefix]), x]);
}

/**
 * Sign arbitrary bytes with a secp256k1 private key.
 * Returns the compact signature as a base64url string (ATProto wire format).
 */
function signSecp256k1(privateKeyPem: string, dataBytes: Buffer): string {
  const signer = crypto.createSign('SHA256');
  signer.update(dataBytes);
  signer.end();
  const derSig = signer.sign(privateKeyPem);
  const compact = derToCompact(derSig);
  return compact.toString('base64url');
}

function keyPairToMultibase(keyPair: AtprotoKeyPair | null | undefined): string {
  if (keyPair?.publicKeyMultibase) return keyPair.publicKeyMultibase;
  const publicKeyPem = keyPair?.publicKeyPem || keyPair?.publicKey;
  if (!publicKeyPem) throw new Error('AT public key not available');
  return secp256k1PubkeyToMultibase(getCompressedPublicKey(publicKeyPem));
}

/** A binding is locally managed unless marked external or unmanaged (identitybindings' defaults). */
function isLocalManagedBinding(binding: IdentityBinding): boolean {
  return binding.atprotoSource !== 'external' && binding.atprotoManaged !== false;
}

/** Same rule as atproto-provisioning: a managed binding with no ATProto identity yet. */
function isUnprovisionedManagedBinding(binding: IdentityBinding): boolean {
  return Boolean(
    isLocalManagedBinding(binding) &&
    !binding.atprotoDid &&
    !binding.atprotoHandle &&
    !binding.atSigningKeyRef &&
    !binding.atRotationKeyRef &&
    !binding.repoInitialized &&
    !binding.repoProjectionFence &&
    binding.status !== 'suspended' &&
    binding.status !== 'deactivated'
  );
}

// ============================================================================
// Moleculer Service
// ============================================================================

export const SigningService = {
  name: 'signing',

  dependencies: ['api', 'keys', 'activitypub.actor', 'identitybindings', 'auth.account'],

  created(this: SigningThis) {
    // Refuse to start with a formerly published token, and in production with
    // a missing or short ACTIVITYPODS_TOKEN. Elsewhere a missing token leaves the signing API
    // refusing every request.
    assertUsableInternalTokens({ names: INTERNAL_TOKEN_ENV_NAMES, production: false });
    // Production needs ACTIVITYPODS_TOKEN itself: the PLC builder, account
    // provisioning and the other internal callers read only that variable.
    assertUsableInternalTokens({ names: ['ACTIVITYPODS_TOKEN'] });
    if (!this.settings.auth.bearerToken) {
      this.logger.warn('[Signing] ACTIVITYPODS_TOKEN is not set: the internal signing API will refuse every request');
      if (readInternalToken(['SIDECAR_TOKEN'])) {
        this.logger.warn(
          '[Signing] SIDECAR_TOKEN is set but is no longer accepted by the internal signing API: ' +
            'set ACTIVITYPODS_TOKEN to the value the sidecar sends'
        );
      }
    }
  },

  async started(this: SigningThis) {
    // Register all internal signing endpoints with the API Gateway.
    // Bearer token auth is enforced inside each handler via this._auth(ctx).
    await this.broker.call('api.addRoute', {
      route: {
        name: 'signing-internal',
        path: '/api/internal',
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false, limit: this.settings.limits.maxBodyBytes } },
        onBeforeCall(ctx: { meta: SigningMeta }, route: unknown, req: { headers: RequestHeaders }) {
          ctx.meta.$headers = req.headers;
        },
        aliases: {
          'POST /signatures/batch': 'signing.signHttpRequestsBatch',
          'POST /signatures/ld': 'signing.signActivityLd',
          'POST /atproto/provision': 'signing.provisionAtprotoIdentity',
          'POST /atproto/commit-sign': 'signing.signAtprotoCommit',
          'POST /atproto/plc-sign': 'signing.signAtprotoPlcOp',
          'POST /atproto/service-auth-sign': 'signing.signAtprotoServiceAuth',
          'POST /atproto/space-delegation-sign': 'signing.signAtprotoSpaceDelegation',
          'POST /atproto/space-credential-sign': 'signing.signAtprotoSpaceCredential',
          'GET  /atproto/public-key': 'signing.getAtprotoPublicKey'
        }
      },
      toBottom: false
    });

    await this.broker.call('api.addRoute', {
      route: {
        name: 'auth-internal',
        path: '/api/internal/auth',
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false } },
        onBeforeCall(ctx: { meta: SigningMeta }, route: unknown, req: { headers: RequestHeaders }) {
          ctx.meta.$headers = req.headers;
        },
        aliases: {
          'POST /verify': 'signing.verifyInternalPassword'
        }
      },
      toBottom: false
    });

    this.logger.info('[Signing] Internal signing routes registered under /api/internal');
  },

  settings: {
    auth: {
      // Must match ACTIVITYPODS_TOKEN in the sidecar's environment.
      // Both sides MUST reference the same shared secret value.
      // No default: without a configured token every signing request is refused.
      bearerToken: readInternalToken(SIGNING_TOKEN_ENV_NAMES)
      // Strong recommendation: also enforce mTLS at the reverse proxy / mesh
    },
    limits: {
      maxBatch: Number(process.env.SIGNING_MAX_BATCH || 500),
      maxBodyBytes: Number(process.env.SIGNING_MAX_BODY_BYTES || 512 * 1024),
      maxClockSkewSeconds: Number(process.env.SIGNING_MAX_SKEW_SECONDS || 300)
    },
    // Signing profiles aligned with Fediverse practice (GoToSocial/Mastodon baseline)
    profiles: {
      ap_get_v1: {
        algorithm: 'rsa-sha256',
        signedHeaders: ['(request-target)', 'host', 'date'],
        requireDigest: false,
        signContentType: false
      },
      ap_post_v1: {
        algorithm: 'rsa-sha256',
        signedHeaders: ['(request-target)', 'host', 'date', 'digest'],
        requireDigest: true,
        signContentType: false
      },
      ap_post_v1_ct: {
        algorithm: 'rsa-sha256',
        signedHeaders: ['(request-target)', 'host', 'date', 'digest', 'content-type'],
        requireDigest: true,
        signContentType: true
      }
    } as Record<string, SigningProfile>
  },

  actions: {
    /**
     * Batch sign HTTP requests for ActivityPub federation.
     *
     * This is the formal contract endpoint that allows the Fedify sidecar to
     * request signatures for outbound federation requests while keeping all private
     * keys inside ActivityPods.
     */
    signHttpRequestsBatch: {
      rest: {
        method: 'POST',
        path: '/api/internal/signatures/batch'
      },
      params: {
        requests: { type: 'array', min: 1 },
        options: {
          type: 'object',
          optional: true,
          props: {
            maxPerBatch: { type: 'number', optional: true },
            failClosedIfActorUnknown: { type: 'boolean', optional: true, default: true }
          }
        }
      },

      async handler(
        this: SigningThis,
        ctx: SigningContext<{
          requests: SignRequest[];
          options?: { maxPerBatch?: number; failClosedIfActorUnknown?: boolean };
        }>
      ) {
        this._auth(ctx);

        const reqs = ctx.params.requests;
        if (reqs.length > this.settings.limits.maxBatch) {
          return {
            results: reqs.map(r => ({
              requestId: r?.requestId,
              ok: false,
              error: {
                code: 'INVALID_INPUT',
                message: `maxBatch=${this.settings.limits.maxBatch} exceeded`,
                retryable: false
              }
            }))
          };
        }

        // Group by actor for one authoritative account/actor/key resolution per batch.
        const byActor = new Map<string, SignRequest[]>();
        for (const r of reqs) {
          const a = r?.actorUri || '';
          if (!byActor.has(a)) byActor.set(a, []);
          (byActor.get(a) as SignRequest[]).push(r);
        }

        const results: (SignError | Record<string, unknown>)[] = [];

        for (const [actorUri, items] of byActor) {
          const authority = await this._validateLocalActor(ctx, actorUri);
          if (!authority.ok) {
            for (const r of items) {
              results.push(this._err(r, authority.error, authority.message, authority.retryable === true));
            }
            continue;
          }

          const material = await this._resolveActivityPubSigningMaterial(
            ctx,
            actorUri,
            authority.account,
            authority.actor
          );
          if (!material.ok) {
            for (const r of items) {
              results.push(this._err(r, material.error, material.message, material.retryable === true));
            }
            continue;
          }

          for (const r of items) {
            // Defence in depth: the sidecar asks for the key of the actor the activity names. Never sign a body
            // for an actor it does not name, nor an activity minted in another Pod of this server (an outbox
            // post mints its activity in the posting outbox owner's Pod). Off switch: POD_ACTOR_BINDING_CHECK=false.
            const bindingReason = isActorBindingEnabled()
              ? signedBodyRefusalReason(this._parseBodyBytes(r), actorUri)
              : null;
            if (bindingReason) {
              this.logger.warn(`[Signing] refused to sign for ${actorUri}: ${bindingReason}`, {
                requestId: r?.requestId
              });
              results.push(this._err(r, 'ACTOR_MISMATCH', bindingReason, false));
              continue;
            }
            results.push(await this._signOne(ctx, actorUri, material.keyId, material.privateKeyPem, r));
          }
        }

        return { results };
      }
    },

    /**
     * Embed an RsaSignature2017 Linked Data signature in a public activity the sidecar publishes through a relay,
     * so the servers the relay passes it to can verify it is the actor's without fetching it again. Same key,
     * actor checks and binding check as signHttpRequestsBatch. Only public Create, Update, Delete and Announce
     * activities are signed. A refusal is not an error for the caller: it sends the activity unsigned.
     */
    signActivityLd: {
      rest: {
        method: 'POST',
        path: '/api/internal/signatures/ld'
      },
      params: {
        actorUri: { type: 'string', min: 1 },
        activity: { type: 'object' }
      },

      async handler(this: SigningThis, ctx: SigningContext<{ actorUri: string; activity: Record<string, unknown> }>) {
        this._auth(ctx);
        if (!isLdSigningEnabled()) {
          return { ok: false, error: { code: 'DISABLED', message: 'LD signing is off', retryable: false } };
        }
        const { actorUri, activity } = ctx.params;

        const shapeReason = ldSignableRefusalReason(activity);
        if (shapeReason) {
          return { ok: false, error: { code: 'NOT_SIGNABLE', message: shapeReason, retryable: false } };
        }

        const authority = await this._validateLocalActor(ctx, actorUri);
        if (!authority.ok) {
          return {
            ok: false,
            error: { code: authority.error, message: authority.message, retryable: authority.retryable === true }
          };
        }

        const bindingReason = isActorBindingEnabled() ? signedBodyRefusalReason(activity, actorUri) : null;
        if (bindingReason) {
          this.logger.warn(`[Signing] refused to LD-sign for ${actorUri}: ${bindingReason}`);
          return { ok: false, error: { code: 'ACTOR_MISMATCH', message: bindingReason, retryable: false } };
        }

        const material = await this._resolveActivityPubSigningMaterial(
          ctx,
          actorUri,
          authority.account,
          authority.actor
        );
        if (!material.ok) {
          return {
            ok: false,
            error: { code: material.error, message: material.message, retryable: material.retryable === true }
          };
        }

        try {
          const documentLoader = await this._ldContextLoader(ctx);
          const signed = await signRsaSignature2017(activity, {
            keyId: material.keyId,
            privateKeyPem: material.privateKeyPem,
            documentLoader
          });
          return { ok: true, activity: signed };
        } catch (error) {
          if (error instanceof LdSignatureError) {
            return { ok: false, error: { code: error.code, message: error.message, retryable: false } };
          }
          this.logger.warn(
            `[Signing] LD signature failed for ${actorUri}: ${(error as Error | null | undefined)?.message || error}`
          );
          return { ok: false, error: { code: 'SIGN_FAILED', message: 'LD signature failed', retryable: true } };
        }
      }
    },

    // =========================================================================
    // ATProto Signing Actions (V6.5 extensions)
    // =========================================================================

    provisionAtprotoIdentity: {
      rest: {
        method: 'POST',
        path: '/api/internal/atproto/provision'
      },
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        webId: { type: 'string', optional: true },
        did: { type: 'string', optional: true },
        handle: { type: 'string', optional: true }
      },

      async handler(
        this: SigningThis,
        ctx: SigningContext<{ canonicalAccountId: string; webId?: string; did?: string; handle?: string }>
      ) {
        this._auth(ctx);

        // This endpoint writes a mock identity (did:plc:<slug>, <slug>.test or a caller-chosen DID and
        // handle); real accounts are provisioned through atproto-provisioning and the PLC directory.
        if (!allowMockAtprotoIdentity()) {
          throw new MoleculerError(
            'Mock ATProto identity provisioning is disabled (production, or real PLC submission enabled)',
            403,
            'MOCK_IDENTITY_DISABLED'
          );
        }

        const canonicalAccountId = ctx.params.canonicalAccountId;
        const webId = ctx.params.webId || canonicalAccountId;
        if (webId !== canonicalAccountId) {
          throw new MoleculerError(
            'webId must match canonicalAccountId for internal ATProto provisioning',
            403,
            'ACCOUNT_BINDING_MISMATCH'
          );
        }
        if (!isSafeHttpUrl(webId)) {
          throw new MoleculerError(
            'canonicalAccountId must be an HTTP(S) WebID without credentials',
            400,
            'INVALID_INPUT'
          );
        }

        // Never overwrite an identity the account already has (its DID, handle
        // or keys, an external or unmanaged identity, a suspended account):
        // that is the repair/rotation tooling's job. Only a managed binding
        // with no ATProto identity yet is provisioned.
        const existing = await this._getIdentityBinding(ctx, canonicalAccountId);
        if (existing && !isUnprovisionedManagedBinding(existing)) {
          throw new MoleculerError(
            'AT identity binding already exists; use the explicit repair/rotation workflow',
            409,
            'IDENTITY_BINDING_EXISTS',
            { canonicalAccountId, status: existing.status || null }
          );
        }

        const slug = new URL(webId).pathname.split('/').filter(Boolean).pop() || 'account';
        const did = ctx.params.did || `did:plc:${slug}`;
        const handle = ctx.params.handle || `${slug}.test`;

        // Ensure SemApps key creation has a dataset context for pod-provider mode.
        const keyCallMeta = {
          ...ctx.meta,
          dataset: slug,
          webId
        };

        const commitKey = await ctx.call<{ keyRef: string }>(
          'keys.generateSecp256k1Key',
          { webId },
          { meta: keyCallMeta }
        );
        const rotationKey = await ctx.call<{ keyRef: string }>(
          'keys.generateSecp256k1Key',
          { webId },
          { meta: keyCallMeta }
        );

        const binding = await ctx.call('identitybindings.upsert', {
          canonicalAccountId,
          webId,
          atprotoDid: did,
          atprotoHandle: handle,
          atSigningKeyRef: commitKey.keyRef,
          atRotationKeyRef: rotationKey.keyRef,
          status: 'active'
        });

        return {
          binding,
          commitKeyRef: commitKey.keyRef,
          rotationKeyRef: rotationKey.keyRef
        };
      }
    },

    signAtprotoCommit: {
      rest: {
        method: 'POST',
        path: '/api/internal/atproto/commit-sign'
      },
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', min: 1 },
        unsignedCommitBytesBase64: { type: 'string', min: 1 },
        rev: { type: 'string', min: 1 }
      },

      async handler(
        this: SigningThis,
        ctx: SigningContext<{ canonicalAccountId: string; did: string; unsignedCommitBytesBase64: string; rev: string }>
      ) {
        this._auth(ctx);

        const { canonicalAccountId, did, unsignedCommitBytesBase64, rev } = ctx.params;

        const binding = await this._requireManagedBinding(ctx, canonicalAccountId, null);
        // An account that is moving in has its imported repository signed with its key here before it is active.
        if (binding.status !== MOVING_IN_STATUS) this._assertBindingStatus(binding, 'active');
        if (!binding.atSigningKeyRef) {
          throw new MoleculerError('atSigningKeyRef not set — AT keys not yet provisioned', 422, 'KEY_UNAVAILABLE', {
            canonicalAccountId
          });
        }
        if (!binding.atprotoDid || did !== binding.atprotoDid) {
          throw new MoleculerError('Caller DID does not match bound DID', 400, 'INVALID_INPUT', {
            supplied: did,
            bound: binding.atprotoDid || null
          });
        }

        // Only an unsigned v3 commit for this DID and revision is signed, never arbitrary bytes.
        const commitBytes = decodeCanonicalBase64(unsignedCommitBytesBase64, 'unsignedCommitBytesBase64');
        assertCommitForBinding({ bytes: commitBytes, did: binding.atprotoDid, rev });
        // A real (DAG-CBOR) commit must move the repository forward: its rev must be after the stored head's.
        if (commitBytes[0] !== 0x7b) await this._assertRevAfterRepoHead(binding.atprotoDid, rev);

        let keyPair: AtprotoKeyPair | null | undefined;
        try {
          keyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef: binding.atSigningKeyRef });
        } catch (e) {
          throw new MoleculerError('AT key lookup failed', 500, 'KEY_UNAVAILABLE', {
            message: (e as Error | null | undefined)?.message
          });
        }
        const privateKeyPem = keyPair?.privateKeyPem || keyPair?.privateKey;
        if (!privateKeyPem) {
          throw new MoleculerError('AT private key not available', 500, 'KEY_UNAVAILABLE', {
            keyRef: binding.atSigningKeyRef
          });
        }

        const resolvedDid = binding.atprotoDid;
        const keyId = `${resolvedDid}#atproto`;

        let signatureBase64Url: string;
        try {
          signatureBase64Url = signSecp256k1(privateKeyPem, commitBytes);
        } catch (e) {
          throw new MoleculerError('Commit signing failed', 500, 'SIGNING_FAILED', {
            message: (e as Error | null | undefined)?.message
          });
        }

        return {
          did: resolvedDid,
          keyId,
          signatureBase64Url,
          algorithm: 'k256',
          signedAt: new Date().toISOString()
        };
      }
    },

    signAtprotoServiceAuth: {
      rest: {
        method: 'POST',
        path: '/api/internal/atproto/service-auth-sign'
      },
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', min: 1 },
        aud: { type: 'string', min: 1, max: 300 },
        lxm: { type: 'string', min: 1, max: 200 },
        // Only for com.atproto.server.createAccount (a move to another server).
        exp: { type: 'number', integer: true, positive: true, optional: true }
      },

      /**
       * A 60-second inter-service token for one chat.bsky or app.bsky method at one
       * allowlisted service, signed with the account's ATProto key, for the
       * PDS's atproto-proxy. The signer builds the token itself.
       */
      async handler(
        this: SigningThis,
        ctx: SigningContext<{ canonicalAccountId: string; did: string; aud: string; lxm: string; exp?: number }>
      ) {
        this._auth(ctx);

        const { canonicalAccountId, did, aud, lxm, exp: requestedExp } = ctx.params;
        const binding = await this._requireManagedBinding(ctx, canonicalAccountId, 'active');
        if (!binding.atprotoDid || did !== binding.atprotoDid) {
          throw new MoleculerError('Caller DID does not match bound DID', 400, 'INVALID_INPUT', {
            supplied: did,
            bound: binding.atprotoDid || null
          });
        }
        if (!binding.atSigningKeyRef) {
          throw new MoleculerError('atSigningKeyRef not set — AT keys not yet provisioned', 422, 'KEY_UNAVAILABLE', {
            canonicalAccountId
          });
        }

        const { signingInput, exp } = buildServiceAuthSigningInput({
          iss: binding.atprotoDid,
          aud,
          lxm,
          nowSeconds: Math.floor(Date.now() / 1000),
          jti: crypto.randomBytes(16).toString('hex'),
          audiences: serviceAuthAudiences(),
          requestedExp
        });

        let keyPair: AtprotoKeyPair | null | undefined;
        try {
          keyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef: binding.atSigningKeyRef });
        } catch (e) {
          throw new MoleculerError('AT key lookup failed', 500, 'KEY_UNAVAILABLE', {
            message: (e as Error | null | undefined)?.message
          });
        }
        const privateKeyPem = keyPair?.privateKeyPem || keyPair?.privateKey;
        if (!privateKeyPem) {
          throw new MoleculerError('AT private key not available', 500, 'KEY_UNAVAILABLE', {
            keyRef: binding.atSigningKeyRef
          });
        }

        let signature: string;
        try {
          signature = signSecp256k1(privateKeyPem, Buffer.from(signingInput, 'utf8'));
        } catch (e) {
          throw new MoleculerError('Service token signing failed', 500, 'SIGNING_FAILED', {
            message: (e as Error | null | undefined)?.message
          });
        }

        return { token: `${signingInput}.${signature}`, exp };
      }
    },

    signAtprotoSpaceDelegation: {
      rest: {
        method: 'POST',
        path: '/api/internal/atproto/space-delegation-sign'
      },
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', min: 1 },
        space: { type: 'string', min: 1, max: 2048 }
      },

      /**
       * A 60-second delegation token for one space (com.atproto.space.getDelegationToken), signed with the account's
       * ATProto key. The signer builds the token itself from the space.
       */
      async handler(
        this: SigningThis,
        ctx: SigningContext<{ canonicalAccountId: string; did: string; space: string }>
      ) {
        this._auth(ctx);
        const { canonicalAccountId, did, space } = ctx.params;
        const binding = await this._requireManagedBinding(ctx, canonicalAccountId, 'active');
        if (!binding.atprotoDid || did !== binding.atprotoDid) {
          throw new MoleculerError('Caller DID does not match bound DID', 400, 'INVALID_INPUT', {
            supplied: did,
            bound: binding.atprotoDid || null
          });
        }
        if (!binding.atSigningKeyRef) {
          throw new MoleculerError('atSigningKeyRef not set — AT keys not yet provisioned', 422, 'KEY_UNAVAILABLE', {
            canonicalAccountId
          });
        }
        const { signingInput, exp } = buildSpaceDelegationSigningInput({
          iss: binding.atprotoDid,
          space,
          nowSeconds: Math.floor(Date.now() / 1000),
          jti: crypto.randomBytes(16).toString('hex')
        });
        let keyPair: AtprotoKeyPair | null | undefined;
        try {
          keyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef: binding.atSigningKeyRef });
        } catch (e) {
          throw new MoleculerError('AT key lookup failed', 500, 'KEY_UNAVAILABLE', {
            message: (e as Error | null | undefined)?.message
          });
        }
        const privateKeyPem = keyPair?.privateKeyPem || keyPair?.privateKey;
        if (!privateKeyPem) {
          throw new MoleculerError('AT private key not available', 500, 'KEY_UNAVAILABLE', {
            keyRef: binding.atSigningKeyRef
          });
        }
        let signature: string;
        try {
          signature = signSecp256k1(privateKeyPem, Buffer.from(signingInput, 'utf8'));
        } catch (e) {
          throw new MoleculerError('Delegation token signing failed', 500, 'SIGNING_FAILED', {
            message: (e as Error | null | undefined)?.message
          });
        }
        return { token: `${signingInput}.${signature}`, exp };
      }
    },

    signAtprotoSpaceCredential: {
      rest: {
        method: 'POST',
        path: '/api/internal/atproto/space-credential-sign'
      },
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', min: 1 },
        space: { type: 'string', min: 1, max: 2048 },
        keyId: { type: 'string', min: 1, max: 128 }
      },

      /**
       * A 10-minute space credential (com.atproto.space.authorizeSpaceSync) for one of the account's own spaces,
       * bound to the holder's P-256 key, signed with the account's ATProto key. The caller has decided the holder may
       * read the space; the signer builds the token itself and signs only for a space the account is the authority of.
       */
      async handler(
        this: SigningThis,
        ctx: SigningContext<{ canonicalAccountId: string; did: string; space: string; keyId: string }>
      ) {
        this._auth(ctx);
        const { canonicalAccountId, did, space, keyId } = ctx.params;
        const binding = await this._requireManagedBinding(ctx, canonicalAccountId, 'active');
        if (!binding.atprotoDid || did !== binding.atprotoDid) {
          throw new MoleculerError('Caller DID does not match bound DID', 400, 'INVALID_INPUT', {
            supplied: did,
            bound: binding.atprotoDid || null
          });
        }
        if (!binding.atSigningKeyRef) {
          throw new MoleculerError('atSigningKeyRef not set — AT keys not yet provisioned', 422, 'KEY_UNAVAILABLE', {
            canonicalAccountId
          });
        }
        const { signingInput, exp } = buildSpaceCredentialSigningInput({
          iss: binding.atprotoDid,
          space,
          keyId,
          nowSeconds: Math.floor(Date.now() / 1000),
          jti: crypto.randomBytes(16).toString('hex')
        });
        let keyPair: AtprotoKeyPair | null | undefined;
        try {
          keyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef: binding.atSigningKeyRef });
        } catch (e) {
          throw new MoleculerError('AT key lookup failed', 500, 'KEY_UNAVAILABLE', {
            message: (e as Error | null | undefined)?.message
          });
        }
        const privateKeyPem = keyPair?.privateKeyPem || keyPair?.privateKey;
        if (!privateKeyPem) {
          throw new MoleculerError('AT private key not available', 500, 'KEY_UNAVAILABLE', {
            keyRef: binding.atSigningKeyRef
          });
        }
        let signature: string;
        try {
          signature = signSecp256k1(privateKeyPem, Buffer.from(signingInput, 'utf8'));
        } catch (e) {
          throw new MoleculerError('Space credential signing failed', 500, 'SIGNING_FAILED', {
            message: (e as Error | null | undefined)?.message
          });
        }
        return { token: `${signingInput}.${signature}`, exp };
      }
    },

    signAtprotoPlcOp: {
      rest: {
        method: 'POST',
        path: '/api/internal/atproto/plc-sign'
      },
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', min: 1 },
        operationBytesBase64: { type: 'string', min: 1 }
      },

      async handler(
        this: SigningThis,
        ctx: SigningContext<{ canonicalAccountId: string; did: string; operationBytesBase64: string }>
      ) {
        this._auth(ctx);

        const { canonicalAccountId, did, operationBytesBase64 } = ctx.params;

        const binding = await this._requireManagedBinding(ctx, canonicalAccountId, null);
        // Only the genesis operation of a pending identity is signed here. An
        // identity with a DID gets no generic rotation/update signing.
        if (binding.atprotoDid) {
          throw new MoleculerError(
            'Generic PLC rotation signing is not exposed; use an explicit state-bound rotation workflow',
            409,
            'PLC_TRANSITION_NOT_AUTHORIZED'
          );
        }
        this._assertBindingStatus(binding, 'pending-plc');
        if (did !== 'did:plc:pending') {
          throw new MoleculerError('PLC genesis requires the pending DID sentinel', 400, 'INVALID_INPUT', {
            supplied: did
          });
        }
        if (!binding.atRotationKeyRef || !binding.atSigningKeyRef) {
          throw new MoleculerError(
            'atRotationKeyRef or atSigningKeyRef not set — keys not yet provisioned',
            422,
            'KEY_UNAVAILABLE',
            { canonicalAccountId }
          );
        }

        const opBytes = decodeCanonicalBase64(operationBytesBase64, 'operationBytesBase64');

        let keyPair: AtprotoKeyPair | null | undefined;
        let signingKeyPair: AtprotoKeyPair | null | undefined;
        try {
          keyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef: binding.atRotationKeyRef });
          signingKeyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef: binding.atSigningKeyRef });
        } catch (e) {
          throw new MoleculerError('AT rotation key lookup failed', 500, 'KEY_UNAVAILABLE', {
            message: (e as Error | null | undefined)?.message
          });
        }

        let rotationKeyMultibase: string;
        let verificationKeyMultibase: string;
        try {
          rotationKeyMultibase = keyPairToMultibase(keyPair);
          verificationKeyMultibase = keyPairToMultibase(signingKeyPair);
        } catch (e) {
          throw new MoleculerError('PLC public key conversion failed', 500, 'KEY_UNAVAILABLE', {
            message: (e as Error | null | undefined)?.message
          });
        }
        assertAuthorizedPlcGenesis({ bytes: opBytes, binding, rotationKeyMultibase, verificationKeyMultibase });

        const privateKeyPem = keyPair?.privateKeyPem || keyPair?.privateKey;
        if (!privateKeyPem) {
          throw new MoleculerError('AT rotation private key not available', 500, 'KEY_UNAVAILABLE', {
            keyRef: binding.atRotationKeyRef
          });
        }

        const resolvedDid = did;
        const keyId = `${resolvedDid}#atproto-rotation-key`;

        let signatureBase64Url: string;
        try {
          signatureBase64Url = signSecp256k1(privateKeyPem, opBytes);
        } catch (e) {
          throw new MoleculerError('PLC op signing failed', 500, 'SIGNING_FAILED', {
            message: (e as Error | null | undefined)?.message
          });
        }

        return {
          did: resolvedDid,
          keyId,
          signatureBase64Url,
          algorithm: 'k256',
          signedAt: new Date().toISOString()
        };
      }
    },

    /**
     * Sign a did:plc update operation with the provider's rotation key, only for an allowlisted transition from the
     * DID's current state (lib/atproto-signing-policy.mts, assertAuthorizedPlcUpdate). The current state is read here,
     * from the PLC directory's audit log, and checked (lib/atproto-plc-log.mts), never taken from the caller: the
     * operation's prev must be the CID of the latest valid operation. The caller only names the transition.
     * A provider key rotation names the new key by its key resource (newKeyRef), which must be this account's.
     */
    signAtprotoPlcUpdate: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', pattern: /^did:plc:[a-z2-7]{24}$/ },
        operationBytesBase64: { type: 'string', min: 1 },
        transition: { type: 'object' },
        newKeyRef: { type: 'string', optional: true }
      },

      async handler(
        this: SigningThis,
        ctx: SigningContext<{
          canonicalAccountId: string;
          did: string;
          operationBytesBase64: string;
          transition: { kind?: unknown; [key: string]: unknown };
          newKeyRef?: string;
        }>
      ) {
        this._auth(ctx);

        const { canonicalAccountId, did, operationBytesBase64, transition, newKeyRef } = ctx.params;
        if (!(PLC_UPDATE_TRANSITIONS as readonly unknown[]).includes(transition?.kind)) {
          throw new MoleculerError('PLC transition is not on the allowlist', 403, 'PLC_TRANSITION_NOT_AUTHORIZED');
        }
        const binding = await this._requireManagedBinding(ctx, canonicalAccountId, 'active');
        if (!binding.atprotoDid || binding.atprotoDid !== did) {
          throw new MoleculerError('Caller DID does not match bound DID', 400, 'INVALID_INPUT', {
            supplied: did,
            bound: binding.atprotoDid || null
          });
        }
        if (!binding.atRotationKeyRef || !binding.atSigningKeyRef) {
          throw new MoleculerError('AT keys not yet provisioned', 422, 'KEY_UNAVAILABLE', { canonicalAccountId });
        }
        const opBytes = decodeCanonicalBase64(operationBytesBase64, 'operationBytesBase64');

        let rotationKeyPair: AtprotoKeyPair | null | undefined;
        let commitKeyPair: AtprotoKeyPair | null | undefined;
        try {
          rotationKeyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef: binding.atRotationKeyRef });
          commitKeyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef: binding.atSigningKeyRef });
        } catch (e) {
          throw new MoleculerError('AT key lookup failed', 500, 'KEY_UNAVAILABLE');
        }
        let provider: { rotationKey: string; commitKey: string; kemKey?: string };
        try {
          provider = {
            rotationKey: `did:key:${keyPairToMultibase(rotationKeyPair)}`,
            commitKey: `did:key:${keyPairToMultibase(commitKeyPair)}`
          };
        } catch (e) {
          throw new MoleculerError('PLC public key conversion failed', 500, 'KEY_UNAVAILABLE');
        }
        // The KEM key, when the account has one: the DID may name only this one (publish-kem-key, and a move away
        // drops it).
        // An unreadable KEM key only blocks its own publication: every other update (a move away above all) goes on
        // without it.
        if (binding.atKemKeyRef) {
          try {
            provider.kemKey = `did:key:${(await this._kemPublicKey(ctx, binding, binding.atKemKeyRef)).publicKeyMultibase}`;
          } catch (e) {
            if (transition.kind === 'publish-kem-key') throw e;
          }
        }

        // A provider key rotation: the new key is one of this account's key resources, never a caller-supplied key.
        let checkedTransition = transition;
        if (transition.kind === 'rotate-provider-key') {
          if (
            typeof newKeyRef !== 'string' ||
            !newKeyRef.startsWith(`${canonicalAccountId.replace(/\/+$/, '')}/`) ||
            newKeyRef === binding.atRotationKeyRef ||
            newKeyRef === binding.atSigningKeyRef
          ) {
            throw new MoleculerError('A provider key rotation needs a new key of this account', 400, 'INVALID_INPUT');
          }
          let newKeyPair: AtprotoKeyPair | null | undefined;
          try {
            newKeyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef: newKeyRef });
          } catch (e) {
            throw new MoleculerError('AT key lookup failed', 500, 'KEY_UNAVAILABLE');
          }
          checkedTransition = { ...transition, newKey: `did:key:${keyPairToMultibase(newKeyPair)}` };
        }
        // Publishing a KEM key names the account's own key only, never a caller-supplied one.
        if (transition.kind === 'publish-kem-key') {
          if (!provider.kemKey) {
            throw new MoleculerError('This account has no KEM key yet', 422, 'KEY_UNAVAILABLE', { canonicalAccountId });
          }
          checkedTransition = { kind: 'publish-kem-key', kemKey: provider.kemKey };
        }

        const current = await this._readPlcState(did);
        assertAuthorizedPlcUpdate({
          bytes: opBytes,
          current,
          transition: checkedTransition as PlcUpdateTransition,
          provider
        });

        const privateKeyPem = rotationKeyPair?.privateKeyPem || rotationKeyPair?.privateKey;
        if (!privateKeyPem) {
          throw new MoleculerError('AT rotation private key not available', 500, 'KEY_UNAVAILABLE');
        }
        let signatureBase64Url: string;
        try {
          signatureBase64Url = signSecp256k1(privateKeyPem, opBytes);
        } catch (e) {
          throw new MoleculerError('PLC op signing failed', 500, 'SIGNING_FAILED');
        }

        return {
          did,
          keyId: `${did}#atproto-rotation-key`,
          signatureBase64Url,
          prev: current.cid,
          algorithm: 'k256',
          signedAt: new Date().toISOString()
        };
      }
    },

    /**
     * Sign a did:plc tombstone with the provider's rotation key, for the operator's retirement of hosted-staging
     * DIDs only (lib/atproto-staging-did-retirement.mts). Not a transition of the user-facing update flow and never
     * aliased to an HTTP route. Refused unless this is the verified hosted-staging provider
     * (paper-release-mode isHostedStagingProvider) and the caller is the retirement action, itself a top-level
     * operator call. The bytes must be exactly { type: 'plc_tombstone', prev } for the DID's current state, read here
     * from the PLC directory's audit log (assertAuthorizedPlcTombstone); the provider rotation key must still be a
     * rotation key of that state, and its PDS must still be this provider's (hostedPdsEndpoint).
     */
    signAtprotoPlcTombstone: {
      visibility: 'public',
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        did: { type: 'string', pattern: /^did:plc:[a-z2-7]{24}$/ },
        operationBytesBase64: { type: 'string', min: 1 }
      },

      async handler(
        this: SigningThis,
        ctx: SigningContext<{ canonicalAccountId: string; did: string; operationBytesBase64: string }>
      ) {
        assertRetirementCaller(ctx);
        assertStagingDidRetirementReleased();
        this._auth(ctx);

        const { canonicalAccountId, did, operationBytesBase64 } = ctx.params;
        const binding = await this._requireManagedBinding(ctx, canonicalAccountId, null);
        if (!binding.atprotoDid || binding.atprotoDid !== did) {
          throw new MoleculerError('Caller DID does not match bound DID', 400, 'INVALID_INPUT');
        }
        if (!binding.atRotationKeyRef) {
          throw new MoleculerError('AT rotation key not yet provisioned', 422, 'KEY_UNAVAILABLE');
        }
        const opBytes = decodeCanonicalBase64(operationBytesBase64, 'operationBytesBase64');

        let rotationKeyPair: AtprotoKeyPair | null | undefined;
        let rotationKey: string;
        try {
          rotationKeyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef: binding.atRotationKeyRef });
          rotationKey = `did:key:${keyPairToMultibase(rotationKeyPair)}`;
        } catch (e) {
          throw new MoleculerError('AT key lookup failed', 500, 'KEY_UNAVAILABLE');
        }

        const current = await this._readPlcState(did);
        // The release can be withdrawn while the directory is read: check it again just before signing.
        assertStagingDidRetirementReleased();
        // Only a DID still hosted here: one the user moved to another PDS (keeping this key) is theirs, not ours.
        assertAuthorizedPlcTombstone({
          bytes: opBytes,
          current,
          provider: { rotationKey },
          // null when the provider has no PDS origin: the check then refuses every tombstone.
          pdsEndpoint: hostedPdsEndpoint(canonicalAccountId) as string
        });

        const privateKeyPem = rotationKeyPair?.privateKeyPem || rotationKeyPair?.privateKey;
        if (!privateKeyPem) {
          throw new MoleculerError('AT rotation private key not available', 500, 'KEY_UNAVAILABLE');
        }
        let signatureBase64Url: string;
        try {
          signatureBase64Url = signSecp256k1(privateKeyPem, opBytes);
        } catch (e) {
          throw new MoleculerError('PLC op signing failed', 500, 'SIGNING_FAILED');
        }
        return {
          did,
          keyId: `${did}#atproto-rotation-key`,
          signatureBase64Url,
          prev: current.cid,
          algorithm: 'k256',
          signedAt: new Date().toISOString()
        };
      }
    },

    /**
     * Make the account's ATProto KEM key (#atproto_kem) when it has none, and answer its public did:key. Only for a
     * locally managed, active identity: an external or moved-away identity's DID document is not ours to change. Never
     * replaces a key the account already has, so it is safe to call again.
     */
    ensureAtprotoKemKey: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 }
      },

      async handler(this: SigningThis, ctx: SigningContext<{ canonicalAccountId: string }>) {
        this._auth(ctx);
        const { canonicalAccountId } = ctx.params;
        const binding = await this._requireManagedBinding(ctx, canonicalAccountId, 'active');
        if (binding.atKemKeyRef)
          return { ...(await this._kemPublicKey(ctx, binding, binding.atKemKeyRef)), created: false };

        const webId = binding.webId || canonicalAccountId;
        const dataset = new URL(webId).pathname.split('/').filter(Boolean)[0] || 'default';
        let generated: { keyRef?: string } | null | undefined;
        try {
          generated = await ctx.call('keys.generateAtprotoKemKey', { webId }, { meta: { dataset, webId } });
        } catch (e) {
          throw new MoleculerError('KEM key generation failed', 500, 'KEY_UNAVAILABLE');
        }
        if (!generated?.keyRef) throw new MoleculerError('KEM key generation failed', 500, 'KEY_UNAVAILABLE');

        // Another run may have made one meanwhile: keep the binding's key, never overwrite it.
        const latest = await this._requireManagedBinding(ctx, canonicalAccountId, 'active');
        if (latest.atKemKeyRef)
          return { ...(await this._kemPublicKey(ctx, latest, latest.atKemKeyRef)), created: false };
        await ctx.call('identitybindings.upsert', { canonicalAccountId, webId, atKemKeyRef: generated.keyRef });
        return { ...(await this._kemPublicKey(ctx, latest, generated.keyRef)), created: true };
      }
    },

    /**
     * The MAC answer to a space read (com.atproto.space), keyed by a secret derived from the account's KEM key and the
     * reader's key share in Accept-Signature (lib/atproto-space-mac.mts). Answers { headers } or null when the request
     * asked for no MAC. The key and the secret never leave this service.
     */
    atprotoSpaceMac: {
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        acceptSignature: { type: 'string', min: 1, max: 4096 },
        profile: { type: 'enum', values: SPACE_MAC_PROFILES as unknown as string[] },
        commit: { type: 'object', optional: true },
        record: { type: 'object', optional: true }
      },

      async handler(
        this: SigningThis,
        ctx: SigningContext<{
          canonicalAccountId: string;
          acceptSignature: string;
          profile: SpaceMacProfile;
          commit?: SpaceMacCommit;
          record?: { uri: string; cid: string };
        }>
      ) {
        this._auth(ctx);
        const { canonicalAccountId, acceptSignature, profile, commit, record } = ctx.params;
        const binding = await this._requireManagedBinding(ctx, canonicalAccountId, null);
        // The MAC vouches for this account's repo, so its subject must name this account's DID.
        const subjectDid =
          commit?.repo ?? (record ? /^at:space\/[^/]+\/[^/]+\/[^/]+\/([^/]+)\//.exec(record.uri)?.[1] : null);
        if (!binding.atprotoDid || subjectDid !== binding.atprotoDid) {
          throw new MoleculerError("The MAC subject is not this account's repo", 403, 'DID_MISMATCH');
        }
        if (!binding.atKemKeyRef) {
          throw new MoleculerError('This account has no KEM key yet', 503, 'KEY_UNAVAILABLE', { canonicalAccountId });
        }
        let pair: { privateKeyPem?: string } | null | undefined;
        try {
          pair = await ctx.call('keys.getAtprotoKemKeyPair', { keyRef: binding.atKemKeyRef });
        } catch (e) {
          throw new MoleculerError('KEM key lookup failed', 500, 'KEY_UNAVAILABLE');
        }
        if (!pair?.privateKeyPem) throw new MoleculerError('KEM key not available', 500, 'KEY_UNAVAILABLE');
        try {
          const headers = await spaceMacHeaders({
            privateKeyPem: pair.privateKeyPem,
            acceptSignature,
            profile,
            commit,
            record
          });
          return headers ? { headers } : null;
        } catch (e) {
          if (e instanceof SpaceMacRequestError) throw new MoleculerError(e.message, 400, 'InvalidSpaceMac');
          throw new MoleculerError('Space MAC failed', 500, 'SIGNING_FAILED');
        }
      }
    },

    getAtprotoPublicKey: {
      rest: {
        method: 'GET',
        path: '/api/internal/atproto/public-key'
      },
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        purpose: { type: 'enum', values: ['commit', 'rotation', 'kem'] }
      },

      async handler(
        this: SigningThis,
        ctx: SigningContext<{ canonicalAccountId: string; purpose: 'commit' | 'rotation' | 'kem' }>
      ) {
        this._auth(ctx);

        const { canonicalAccountId, purpose } = ctx.params;

        let binding: IdentityBinding | null | undefined;
        try {
          binding = await ctx.call('identitybindings.getByCanonicalAccountId', { canonicalAccountId });
        } catch (e) {
          throw new MoleculerError('IdentityBinding lookup failed', 500, 'KEY_UNAVAILABLE', {
            message: (e as Error | null | undefined)?.message
          });
        }
        if (!binding) {
          throw new MoleculerError('IdentityBinding not found', 404, 'ACTOR_NOT_FOUND', { canonicalAccountId });
        }

        if (purpose === 'kem') {
          // A missing KEM key is a normal state (an account made before spaces support): answered as null.
          if (!binding.atKemKeyRef) return null;
          return this._kemPublicKey(ctx, binding, binding.atKemKeyRef);
        }

        const keyRef = purpose === 'commit' ? binding.atSigningKeyRef : binding.atRotationKeyRef;
        if (!keyRef) {
          throw new MoleculerError(
            `${purpose === 'commit' ? 'atSigningKeyRef' : 'atRotationKeyRef'} not set`,
            422,
            'KEY_UNAVAILABLE',
            { canonicalAccountId, purpose }
          );
        }

        let keyPair: AtprotoKeyPair | null | undefined;
        try {
          keyPair = await ctx.call('keys.getAtprotoKeyPair', { keyRef });
        } catch (e) {
          throw new MoleculerError('AT key lookup failed', 500, 'KEY_UNAVAILABLE', {
            message: (e as Error | null | undefined)?.message
          });
        }
        const publicKeyPem = keyPair?.publicKeyPem || keyPair?.publicKey;
        if (!publicKeyPem && !keyPair?.publicKeyMultibase) {
          throw new MoleculerError('AT public key not available', 500, 'KEY_UNAVAILABLE', { keyRef });
        }

        let publicKeyMultibase = keyPair?.publicKeyMultibase;
        if (!publicKeyMultibase) {
          try {
            const compressed = getCompressedPublicKey(publicKeyPem as string);
            publicKeyMultibase = secp256k1PubkeyToMultibase(compressed);
          } catch (e) {
            throw new MoleculerError('Public key conversion failed', 500, 'KEY_UNAVAILABLE', {
              message: (e as Error | null | undefined)?.message
            });
          }
        }

        const resolvedDid = binding.atprotoDid || null;
        const keyFragment = purpose === 'commit' ? 'atproto' : 'atproto-rotation-key';
        const keyId = resolvedDid ? `${resolvedDid}#${keyFragment}` : `#${keyFragment}`;

        return {
          ...(resolvedDid ? { did: resolvedDid } : {}),
          keyId,
          publicKeyMultibase,
          algorithm: 'k256'
        };
      }
    },

    verifyInternalPassword: {
      rest: {
        method: 'POST',
        path: '/api/internal/auth/verify'
      },
      params: {
        canonicalAccountId: { type: 'string', min: 1 },
        password: { type: 'string', min: 1 }
      },

      async handler(this: SigningThis, ctx: SigningContext<{ canonicalAccountId: string; password: string }>) {
        this._auth(ctx);

        // An unknown account and a wrong password get the same 401, and
        // failures are rate limited per account (lib/internal-password-verify).
        this.passwordVerifyLimiter ??= new PasswordVerifyLimiter();
        return verifyInternalPassword(ctx, this.passwordVerifyLimiter);
      }
    }
  },

  methods: {
    /**
     * The DID's current PLC state, read from the configured directory's audit log and checked. The directory is the
     * one PLC submission uses (APODS_ATPROTO_PLC_DIRECTORY_URL).
     */
    async _readPlcState(this: SigningThis, did: string): Promise<PlcLogState> {
      let log: unknown;
      try {
        log = await fetchPlcAuditLog({
          directory: resolvePlcDirectory(),
          did,
          timeoutMs: Number(process.env.APODS_ATPROTO_PLC_HTTP_TIMEOUT_MS) || 10000
        });
      } catch (e) {
        throw new MoleculerError('The PLC directory could not be read', 503, 'PLC_DIRECTORY_UNAVAILABLE', {
          retryable: true,
          reason: (e as Error | null | undefined)?.message || null
        });
      }
      return validatePlcAuditLog(did, log);
    },

    /**
     * Refuse a commit whose rev is not after the DID's repository head (plan v2 §2.4 step 3). A DID with no
     * repository in this deployment's atproto-repo shards (none deployed, or not created yet) has no head to compare.
     * The head is read without the caller's metadata, so the bearer token is not passed on.
     */
    async _assertRevAfterRepoHead(this: SigningThis, did: string, rev: string): Promise<void> {
      const broker = this.broker;
      if (!broker || !broker.registry || !hasRepoService(broker)) return;
      let head: { rev?: unknown } | null | undefined;
      try {
        head = await callRepo(broker, broker, 'getHead', { did });
      } catch (e) {
        if (
          (e as { type?: unknown } | null | undefined)?.type === 'RepoNotFound' ||
          (e as { type?: unknown } | null | undefined)?.type === 'InvalidDid'
        )
          return;
        throw new MoleculerError('Repository head is unavailable', 503, 'REPO_HEAD_UNAVAILABLE', { retryable: true });
      }
      if (typeof head?.rev !== 'string' || !(rev > head.rev)) {
        throw new MoleculerError('Commit revision is not after the repository head', 409, 'REV_NOT_AFTER_HEAD', {
          rev,
          head: head?.rev ?? null
        });
      }
    },

    /**
     * Context loader for LD signatures: bundled activitystreams, security/v1 and identity/v1, plus the contexts
     * this provider itself puts on its activities (served from SemApps' cache). Nothing else is fetched.
     */
    async _ldContextLoader(this: SigningThis, ctx: SigningContext): Promise<DocumentLoader> {
      let allowed: string[] = [];
      try {
        const context = await ctx.call('jsonld.context.get');
        allowed = (Array.isArray(context) ? context : [context]).filter(c => typeof c === 'string');
      } catch {
        allowed = [];
      }
      return createContextLoader({
        allowed,
        fallback: async url => {
          const loaded = await ctx.call<{ document?: unknown } | null | undefined>(
            'jsonld.document-loader.loadWithCache',
            { url }
          );
          return loaded?.document;
        }
      });
    },

    _auth(this: SigningThis, ctx: { meta?: SigningMeta }): void {
      const auth = ctx.meta?.$headers?.authorization || ctx.meta?.$headers?.Authorization;
      if (!auth || !String(auth).startsWith('Bearer ')) {
        throw new MoleculerError('Missing bearer token', 401, 'AUTH_FAILED');
      }
      const token = String(auth).slice(7);
      if (!internalTokenMatches(token, this.settings.auth.bearerToken)) {
        throw new MoleculerError('Invalid bearer token', 403, 'AUTH_FAILED');
      }
    },

    async _getIdentityBinding(
      this: SigningThis,
      ctx: SigningContext,
      canonicalAccountId: string
    ): Promise<IdentityBinding | null> {
      try {
        return await ctx.call<IdentityBinding | null>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId
        });
      } catch (e) {
        throw new MoleculerError('IdentityBinding lookup failed', 500, 'KEY_UNAVAILABLE', {
          message: (e as Error | null | undefined)?.message
        });
      }
    },

    /**
     * The account's binding, refused unless it is this account's and locally
     * managed, and (when expectedStatus is given) in that status.
     */
    async _kemPublicKey(this: SigningThis, ctx: SigningContext, binding: IdentityBinding, keyRef: string) {
      let answer: { publicKeyMultibase?: string } | null | undefined;
      try {
        answer = await ctx.call('keys.getAtprotoKemPublicKey', { keyRef });
      } catch (e) {
        throw new MoleculerError('KEM key lookup failed', 500, 'KEY_UNAVAILABLE');
      }
      if (!answer?.publicKeyMultibase) throw new MoleculerError('KEM public key not available', 500, 'KEY_UNAVAILABLE');
      const did = binding.atprotoDid || null;
      return {
        ...(did ? { did } : {}),
        keyId: did ? `${did}#atproto_kem` : '#atproto_kem',
        publicKeyMultibase: answer.publicKeyMultibase,
        algorithm: 'p256'
      };
    },

    async _requireManagedBinding(
      this: SigningThis,
      ctx: SigningContext,
      canonicalAccountId: string,
      expectedStatus: string | null
    ): Promise<IdentityBinding> {
      const binding = await this._getIdentityBinding(ctx, canonicalAccountId);
      if (!binding) {
        throw new MoleculerError('IdentityBinding not found', 404, 'ACTOR_NOT_FOUND', { canonicalAccountId });
      }
      if (
        binding.canonicalAccountId !== canonicalAccountId ||
        (binding.webId != null && binding.webId !== canonicalAccountId)
      ) {
        throw new MoleculerError('Identity binding account mismatch', 403, 'IDENTITY_BINDING_MISMATCH');
      }
      if (!isLocalManagedBinding(binding)) {
        throw new MoleculerError('AT identity is not locally managed', 403, 'IDENTITY_BINDING_NOT_MANAGED');
      }
      if (expectedStatus) this._assertBindingStatus(binding, expectedStatus);
      return binding;
    },

    // Every binding the identity binding store writes has a status. A binding
    // object with none (an in-process fixture) is not refused for it.
    _assertBindingStatus(this: SigningThis, binding: IdentityBinding, expectedStatus: string): void {
      if (binding.status != null && binding.status !== expectedStatus) {
        throw new MoleculerError(`AT identity binding is not ${expectedStatus}`, 403, 'IDENTITY_BINDING_INACTIVE', {
          status: binding.status
        });
      }
    },

    _err(
      this: SigningThis,
      r: SignRequest | null | undefined,
      code: string,
      message: string,
      retryable: boolean
    ): SignError {
      return {
        requestId: r?.requestId,
        ok: false,
        error: { code, message, retryable }
      };
    },

    /**
     * Prove that actorUri is an actor controlled by an account in this exact
     * ActivityPods deployment. Same-host URL shape is never sufficient.
     */
    async _validateLocalActor(this: SigningThis, ctx: SigningContext, actorUri: string): Promise<ActorAuthority> {
      if (!isSafeHttpUrl(actorUri)) {
        return {
          ok: false,
          error: 'INVALID_INPUT',
          message: 'actorUri must be an HTTP(S) URL without credentials',
          retryable: false
        };
      }

      let account: LocalAccount | null | undefined;
      try {
        account = await ctx.call('auth.account.findByWebId', { webId: actorUri });
      } catch {
        return {
          ok: false,
          error: 'ACTOR_NOT_LOCAL',
          message: 'local account verification unavailable',
          retryable: true
        };
      }

      if (!account || account.webId !== actorUri || !account.username) {
        return {
          ok: false,
          error: 'ACTOR_NOT_LOCAL',
          message: 'actorUri is not bound to a local ActivityPods account',
          retryable: false
        };
      }

      // Read the actor from its own dataset. Without a dataset SemApps fetches it over HTTP, and the
      // public document presents the key at <actor>#main-key, which no stored key pair names.
      let actor: Resource | null | undefined;
      try {
        actor = await ctx.call(
          'activitypub.actor.get',
          { actorUri, webId: 'system' },
          { meta: { ...ctx.meta, dataset: account.username, webId: actorUri } }
        );
      } catch {
        return {
          ok: false,
          error: 'ACTOR_NOT_LOCAL',
          message: 'local actor verification unavailable',
          retryable: true
        };
      }

      if (!actor || getResourceId(actor) !== actorUri) {
        return {
          ok: false,
          error: 'ACTOR_NOT_LOCAL',
          message: 'local account does not resolve to the requested ActivityPub actor',
          retryable: false
        };
      }

      return { ok: true, account, actor };
    },

    /**
     * Inactive stored-public-Create JCS proof qualification. This is a local
     * method, not a Moleculer action or route, and has no delivering caller.
     * Never accept an arbitrary activity or private key from the sidecar.
     */
    async _signStoredPublicRootCreateProof(
      this: SigningThis, ctx: SigningContext, actorUri: string, rootUri: string, activityUri: string
    ): Promise<StoredPublicCreateProofResult> {
      const authority = await this._validateLocalActor(ctx, actorUri);
      if (!authority.ok) return { ok: false, error: 'NOT_AUTHORIZED', retryable: authority.retryable === true };
      return signStoredPublicRootCreateProof(ctx, {
        actorUri, rootUri, activityUri, account: authority.account, baseUrl: process.env.SEMAPPS_HOME_URL
      });
    },

    /** Inactive local receipt qualification; never an action or admission emitter. */
    async _qualifyRootCreateAdmission(
      this: SigningThis, ctx: SigningContext, actorUri: string, rootUri: string, activityUri: string
    ): Promise<RootAdmissionResult> {
      const authority = await this._validateLocalActor(ctx, actorUri);
      if (!authority.ok) return { ok: false, error: 'NOT_AUTHORIZED', retryable: authority.retryable === true };
      return qualifyRootCreateAdmission(ctx, {
        actorUri, rootUri, activityUri, account: authority.account, baseUrl: process.env.SEMAPPS_HOME_URL
      });
    },

    /** Historical receipt read, still owner-account scoped; no delivery permission. */
    async _readRootCreateAdmission(
      this: SigningThis, ctx: SigningContext, actorUri: string, rootUri: string, activityUri: string
    ) {
      const authority = await this._validateLocalActor(ctx, actorUri);
      if (!authority.ok) return null;
      return readRootCreateAdmission(ctx, {
        actorUri, rootUri, activityUri, account: authority.account, baseUrl: process.env.SEMAPPS_HOME_URL
      });
    },

    /**
     * Resolve the actor's attached RSA key through SemApps' real key service.
     * The private key stays inside ActivityPods; the keyId comes from the
     * signer-controlled public-key linkage, never from the caller.
     */
    async _resolveActivityPubSigningMaterial(
      this: SigningThis,
      ctx: SigningContext,
      actorUri: string,
      account: LocalAccount,
      actor: Resource
    ): Promise<SigningMaterial> {
      const dataset = String(account?.username || '').trim();
      if (!dataset) {
        return {
          ok: false,
          error: 'KEY_UNAVAILABLE',
          message: 'local account dataset is unavailable',
          retryable: false
        };
      }

      let keyPairs: unknown;
      try {
        keyPairs = await ctx.call(
          'keys.getOrCreateWebIdKeys',
          { webId: actorUri, keyType: RSA_KEY_TYPE },
          { meta: { ...ctx.meta, dataset, webId: actorUri } }
        );
      } catch {
        return { ok: false, error: 'KEY_UNAVAILABLE', message: 'RSA key lookup unavailable', retryable: true };
      }

      if (!Array.isArray(keyPairs)) {
        return {
          ok: false,
          error: 'KEY_UNAVAILABLE',
          message: 'RSA key lookup returned an invalid result',
          retryable: false
        };
      }

      const attachedPublicKeyIds = new Set(
        asArray(actor?.publicKey)
          .map(key => (typeof key === 'string' ? key : getResourceId(key)))
          .filter(id => typeof id === 'string' && id.length > 0)
      );

      const candidates = (keyPairs as (RsaKeyPair | null | undefined)[]).filter(key => {
        const keyId = key?.['rdfs:seeAlso'];
        return (
          key &&
          key.owner === actorUri &&
          key.controller === actorUri &&
          typeof key.privateKeyPem === 'string' &&
          key.privateKeyPem.length > 0 &&
          isSafeHttpUrl(keyId) &&
          attachedPublicKeyIds.has(keyId)
        );
      });

      if (candidates.length !== 1) {
        return {
          ok: false,
          error: 'KEY_UNAVAILABLE',
          message:
            candidates.length === 0
              ? 'no unambiguous actor-controlled RSA signing key is attached to the actor'
              : 'multiple actor-controlled RSA signing keys are attached to the actor',
          retryable: false
        };
      }

      // The filter above checked that it exists and that its private key is a non-empty string.
      const keyPair = candidates[0] as RsaKeyPair;
      // Other servers see this key at <actor>#main-key (ActorMainKeyMiddleware), as Mastodon
      // publishes it; sign with that keyId so servers that only resolve that form (Bonfire) verify us.
      const keyId = mainKeyIdFor(actorUri);
      if (!keyId) {
        return {
          ok: false,
          error: 'KEY_UNAVAILABLE',
          message: 'actor URI cannot carry a main-key keyId',
          retryable: false
        };
      }
      return {
        ok: true,
        keyId,
        privateKeyPem: keyPair.privateKeyPem as string
      };
    },

    _parseBodyBytes(this: SigningThis, r: SignRequest | null | undefined): Buffer | null {
      const body = r?.body;
      if (!body) return null;

      const bytesStr = body?.bytes;
      if (typeof bytesStr !== 'string') return null;
      return Buffer.from(bytesStr, body?.encoding === 'utf8' ? 'utf8' : 'utf8');
    },

    _validateDateSkew(this: SigningThis, dateStr: string): boolean {
      return isDateWithinSkew(dateStr, this.settings.limits.maxClockSkewSeconds);
    },

    async _signOne(
      this: SigningThis,
      ctx: SigningContext,
      actorUri: string,
      keyId: string,
      privateKeyPem: string,
      r: SignRequest
    ): Promise<SignError | Record<string, unknown>> {
      try {
        const requestId = r?.requestId;
        const method = normalizeMethod(r?.method);
        const profileName = r?.profile;

        const profile = this.settings.profiles[profileName as string];
        if (!profile) {
          return this._err(r, 'PROFILE_NOT_ALLOWED', `unknown profile: ${profileName}`, false);
        }

        const requestedFormat = r?.signatureFormat;
        if (requestedFormat != null && requestedFormat !== 'rfc9421' && requestedFormat !== 'cavage') {
          return this._err(r, 'INVALID_INPUT', 'signatureFormat must be rfc9421 or cavage', false);
        }
        const signatureFormat: HttpSignatureFormat =
          requestedFormat === 'rfc9421' && isRfc9421OutboundEnabled() ? 'rfc9421' : 'cavage';

        const host = r?.target?.host;
        const path = r?.target?.path;
        const query = r?.target?.query || '';

        if (!assertHost(host)) {
          return this._err(r, 'INVALID_INPUT', 'target.host invalid', false);
        }
        if (!assertPath(path)) {
          return this._err(r, 'INVALID_INPUT', 'target.path invalid', false);
        }
        if (!method || !['GET', 'POST', 'PUT', 'DELETE', 'PATCH'].includes(method)) {
          return this._err(r, 'INVALID_INPUT', 'method invalid', false);
        }

        let date = r?.headers?.date;
        if (!date) {
          date = toHttpDate();
        }
        if (!this._validateDateSkew(date)) {
          return this._err(r, 'INVALID_INPUT', 'date skew too large', false);
        }

        let digest = null;
        let bodySha256Base64 = null;

        if (profile.requireDigest) {
          const digestMode = r?.digest?.mode || 'server_compute';

          if (digestMode === 'server_compute') {
            const bodyBuf = this._parseBodyBytes(r);
            if (!bodyBuf) {
              return this._err(r, 'INVALID_INPUT', 'body.bytes required for POST profile', false);
            }
            if (bodyBuf.length > this.settings.limits.maxBodyBytes) {
              return this._err(r, 'BODY_TOO_LARGE', `body exceeds ${this.settings.limits.maxBodyBytes} bytes`, false);
            }
            bodySha256Base64 = sha256Base64(bodyBuf);
            digest = `SHA-256=${bodySha256Base64}`;
          } else if (digestMode === 'caller_provided_strict') {
            const providedDigest = r?.digest?.value;
            const providedBodyHash = r?.digest?.bodyHashSha256Base64;
            const bodyBuf = this._parseBodyBytes(r);

            if (!providedDigest || !bodyBuf) {
              return this._err(
                r,
                'INVALID_INPUT',
                'digest.value and body.bytes required for caller_provided_strict',
                false
              );
            }

            const computedHash = sha256Base64(bodyBuf);
            if (providedBodyHash && providedBodyHash !== computedHash) {
              return this._err(r, 'DIGEST_MISMATCH', 'provided bodyHashSha256Base64 does not match body', false);
            }

            const expectedDigest = `SHA-256=${computedHash}`;
            if (providedDigest !== expectedDigest) {
              return this._err(r, 'DIGEST_MISMATCH', 'provided digest does not match computed digest', false);
            }

            digest = providedDigest;
            bodySha256Base64 = computedHash;
          } else {
            return this._err(r, 'INVALID_INPUT', `unknown digest.mode: ${digestMode}`, false);
          }
        }

        if (signatureFormat === 'rfc9421') {
          const scheme = r?.target?.scheme ?? 'https';
          if (scheme !== 'https' && scheme !== 'http') {
            return this._err(r, 'INVALID_INPUT', 'target.scheme must be https or http', false);
          }
          const targetUri = rfc9421TargetUri(scheme as string, host, path, query);
          if (!targetUri) {
            return this._err(r, 'INVALID_INPUT', 'target does not form a valid @target-uri', false);
          }
          if (!isPlainSfString(keyId)) {
            return this._err(r, 'KEY_UNAVAILABLE', 'keyId cannot be carried in an RFC 9421 keyid parameter', false);
          }
          const contentDigest = bodySha256Base64 ? `sha-256=:${bodySha256Base64}:` : null;
          // Receivers refuse an RFC 9421 request with a body whose digest is not signed.
          if (!contentDigest && method !== 'GET') {
            return this._err(r, 'INVALID_INPUT', 'an RFC 9421 request with a body needs a digest profile', false);
          }
          const signed = signRfc9421(privateKeyPem, {
            method,
            targetUri,
            contentDigest,
            keyId,
            created: Math.floor(Date.parse(date) / 1000)
          });
          const rfc9421Headers: Record<string, string> = {
            Date: date,
            'Signature-Input': signed.signatureInput,
            Signature: signed.signature
          };
          if (contentDigest) {
            rfc9421Headers['Content-Digest'] = contentDigest;
            // Not signed; kept for servers that check a body's Digest whatever the signature covers.
            rfc9421Headers.Digest = digest as string;
          }
          return {
            requestId,
            ok: true,
            actorUri,
            profile: profileName,
            signatureFormat,
            signedComponents: { method, path, host },
            outHeaders: rfc9421Headers,
            meta: {
              keyId,
              algorithm: RFC9421_ALGORITHM,
              signedHeaders: signed.components.join(' '),
              signatureFormat,
              bodySha256Base64
            }
          };
        }

        const contentType = r?.headers?.contentType || 'application/activity+json';
        const requestTarget = buildRequestTarget(method, path, query);

        const signingString = buildSigningString(
          { requestTarget, host, date, digest, contentType },
          profile.signedHeaders
        );

        const signature = signRsaSha256(privateKeyPem, signingString);

        const signedHeadersList = profile.signedHeaders.join(' ');
        const signatureHeader = [
          `keyId="${keyId}"`,
          `algorithm="${profile.algorithm}"`,
          `headers="${signedHeadersList}"`,
          `signature="${signature}"`
        ].join(',');

        const outHeaders: Record<string, string> = {
          Date: date,
          Signature: signatureHeader
        };
        if (digest) {
          outHeaders.Digest = digest;
        }

        return {
          requestId,
          ok: true,
          actorUri,
          profile: profileName,
          signatureFormat,
          signedComponents: {
            method,
            path,
            host
          },
          outHeaders,
          meta: {
            keyId,
            algorithm: profile.algorithm,
            signedHeaders: signedHeadersList,
            bodySha256Base64
          }
        };
      } catch (e) {
        return this._err(r, 'INTERNAL_ERROR', (e as Error | null | undefined)?.message || 'signing failed', true);
      }
    }
  }
};

export default SigningService;
