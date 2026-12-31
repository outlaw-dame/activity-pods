import crypto from 'crypto';
import moleculer from 'moleculer';
import {
  resolvePlcDirectory,
  allowMockAtprotoIdentity,
  plcSubmissionEnabled
} from '../../utils/atproto-plc-directory-policy.mts';
import { requireVerifiedManagedRepoProof } from '../../utils/atproto-managed-repo-proof-policy.mts';
import type { VerifiedManagedRepoProof } from '../../utils/atproto-managed-repo-proof-policy.mts';
import { callRepo } from '../../lib/atproto-repo/repo-router.mts';
import type { RouterBroker } from '../../lib/atproto-repo/repo-router.mts';
import paperReleaseMode from '../../utils/paper-release-mode.mts';

const { MoleculerError } = moleculer.Errors;
/** The one in lib/atproto-move-in.mts, checked by its type: this file's runtime imports are kept to a few. */
const MOVING_IN_STATUS: typeof import('../../lib/atproto-move-in.mts').MOVING_IN_STATUS = 'moving-in';

/**
 * The production lock on new ATProto identities. Outside production it is open (development and tests). In production
 * it is open only for the ordinary provider on a verified hosted-staging deployment: PAPER_RELEASE_MODE=hosted-staging
 * with an unexpired staging authorization signed by the staging operator key for this exact Railway project and
 * environment (utils/paper-release-mode.mts isHostedStagingProvider, re-checked on every call). That check allows the
 * provider's own triplestore admin password, which the normal backend needs to create each Pod's dataset; every other
 * hosted-staging refusal applies. Every other production deployment stays locked until the production release
 * (firehose) phase.
 */
export function atprotoProvisioningReleased(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.NODE_ENV !== 'production') return true;
  return paperReleaseMode.isHostedStagingProvider({ env });
}

// ATProto handle syntax (RFC-1035 hostname, ≥2 labels, TLD does not start
// with a digit). See https://atproto.com/specs/handle
const HANDLE_HOSTNAME_RE = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/;

// 253 (max DNS name) − 9 (`_atproto.` prefix used by the DNS TXT
// resolution method) = 244. Spec recommends this practical ceiling so a
// handle can always be resolved via DNS TXT.
const HANDLE_MAX_LENGTH = 244;

// TLDs reserved for testing/development per RFC 6761 and the atproto handle
// spec. Refused in production deployments to prevent unresolvable handles.
const RESERVED_DEV_TLDS = new Set<string | undefined>([
  'test',
  'localhost',
  'local',
  'invalid',
  'example',
  'internal',
  'alt',
  'arpa',
  'onion'
]);

const BASE32_LOWER_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

/* eslint-disable no-bitwise */
/**
 * RFC 4648 base32-lower without padding, used for did:plc identifiers.
 * @param {Buffer} bytes bytes to encode
 * @returns {string} base32-lower encoded value
 */
function base32LowerEncode(bytes: Buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  // eslint-disable-next-line @typescript-eslint/prefer-for-of -- the loop is kept as it was before the conversion
  for (let index = 0; index < bytes.length; index += 1) {
    value = (value << 8) | (bytes[index] as number);
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += BASE32_LOWER_ALPHABET[(value >>> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    output += BASE32_LOWER_ALPHABET[(value << (5 - bits)) & 0x1f];
  }
  return output;
}
/* eslint-enable no-bitwise */

/** A DID method provisioning can mint. */
type DidMethod = 'plc' | 'web';
/** An identity binding, as identitybindings.getByCanonicalAccountId answers it. */
interface Binding {
  webId?: string | null;
  activityPubActorId?: string | null;
  atprotoDid?: string | null;
  atprotoHandle?: string | null;
  atprotoSource?: string;
  atprotoManaged?: unknown;
  atprotoPdsUrl?: string | null;
  atSigningKeyRef?: string | null;
  atRotationKeyRef?: string | null;
  repoInitialized?: unknown;
  repoRootCid?: string | null;
  repoRev?: string | null;
  repoProjectionFence?: unknown;
  status?: string | null;
  createdAt?: string | null;
}
/** What keys.generateSecp256k1Key answers. */
interface GeneratedKey {
  keyRef?: string;
}
/** What atproto-plc-submitter.buildAndEnqueue answers. */
interface PlcEnqueueResult {
  did: string;
}
/** What atproto-plc-submitter.submit answers. */
interface PlcSubmitResult {
  status?: string;
  attempts?: number;
  state?: { attempts?: number };
  nextAttemptAt?: string;
  lastError?: string;
}
/** Options of a Moleculer call, as the service passes them. */
interface CallOptions {
  meta?: Record<string, unknown>;
  nodeID?: string;
}
/** What atproto-repo.createRepo and verifyRepo answer. */
interface RepoHeadResult {
  cid: string;
  rev: string;
}
/** The parameters of atproto-provisioning.provisionForAccount. */
interface ProvisionParams {
  canonicalAccountId: string;
  webId: string;
  requestedHandle?: string;
  activityPubActorId?: string;
  activityPubHandle?: string;
  didMethod: DidMethod;
  profile?: { displayName?: string; summary?: string };
  force?: boolean;
}
/** The parts of a Moleculer Context the action and the methods use. */
interface ProvisioningContext {
  params: ProvisionParams;
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: CallOptions) => Promise<T>;
}
/** The parameters of atproto-provisioning.prepareMoveIn. */
interface PrepareMoveInParams {
  canonicalAccountId: string;
  webId: string;
  did: string;
  keepHandle?: string;
  requestedHandle?: string;
  activityPubActorId?: string;
  activityPubHandle?: string;
}
/** The parts of a Moleculer Context the move-in actions use. */
type MoveInContext<P> = { params: P } & Pick<ProvisioningContext, 'call'>;
/** The parts of a Moleculer Context the methods use. */
type CallContext = Pick<ProvisioningContext, 'call'>;
/** The service's settings. */
interface ProvisioningSettings {
  internalBearerToken: string;
  localPdsBaseUrl: string;
  handleDomain: string;
  plcDirectoryUrl: string;
  allowMockAtprotoIdentity: boolean;
  plcSubmissionEnabled: boolean;
}
/** The account and identity a repository is bootstrapped or verified for. */
interface RepoIdentity {
  canonicalAccountId: string;
  did: string | null | undefined;
  handle: string | null | undefined;
}
/** The identity a did:plc is created for. */
interface PlcDidInput {
  canonicalAccountId: string;
  webId: string;
  handle: string;
  commitKeyRef: string;
  rotationKeyRef: string;
  pdsEndpoint: string;
}
/** A provisional binding, written before the PLC genesis operation is submitted. */
interface ProvisionalBindingInput {
  canonicalAccountId: string;
  webId: string;
  activityPubActorId?: string;
  activityPubHandle?: string;
  atprotoHandle: string;
  localPdsUrl: string;
  commitKeyRef: string;
  rotationKeyRef: string;
}
/** What provisionForAccount and the pending PLC completion answer. */
interface ProvisionResult {
  did: string | null | undefined;
  handle: string | null | undefined;
  atSigningKeyRef: string | null | undefined;
  atRotationKeyRef: string | null | undefined;
  atprotoPdsUrl: string | null;
  repoInitialized: boolean;
  createdAt: string;
}
/** The parts of the service the action, the methods and started() use. */
interface ProvisioningServiceThis {
  settings: ProvisioningSettings;
  broker: RouterBroker;
  logger: { info: (message: string) => void; warn: (message: string) => void };
  _buildKeyMeta: (webId: string) => { dataset: string; webId: string };
  _signingCallMeta: () => CallOptions;
  _isUnprovisionedManagedBinding: (binding: Binding | null | undefined) => boolean;
  _generateAtprotoKeys: (ctx: CallContext, webId: string) => Promise<{ commitKeyRef: string; rotationKeyRef: string }>;
  _isRecoverablePlcProvisioningBinding: (binding: Binding | null | undefined, didMethod: DidMethod) => boolean;
  _writeProvisionalAtprotoBinding: (ctx: CallContext, input: ProvisionalBindingInput) => Promise<void>;
  _completePendingPlcProvisioning: (
    ctx: CallContext,
    input: { canonicalAccountId: string; webId: string; binding: Binding }
  ) => Promise<ProvisionResult>;
  _resolveLocalPdsUrl: (webId: string | null | undefined) => string;
  resolveHandle: (input: { usernameHint?: string; canonicalAccountId: string; webId: string }) => Promise<string>;
  _usernameFromWebId: (webId: string) => string;
  _handleLabelFromUsername: (username: string) => string;
  _effectiveHandleDomain: () => string;
  _assertHandleSpecCompliant: (handle: unknown) => void;
  _assertHandleSafeForEnvironment: (handle: string) => void;
  _provenOwnHandle: (ctx: Pick<MoveInContext<unknown>, 'call'>, ownHandle: string, did: string) => Promise<string>;
  _assertHandleSafeForPlcSubmission: (handle: string) => void;
  _assertPdsSafeForPlcSubmission: (pdsEndpoint: string) => void;
  createPlcDid: (ctx: CallContext, input: PlcDidInput) => Promise<string>;
  createDidWeb: (
    ctx: CallContext,
    input: { canonicalAccountId: string; webId: string; handle: string }
  ) => Promise<string>;
  _requiresVerifiedManagedRepo: () => boolean;
  _trustedManagedRepositoryProof: (
    ctx: CallContext,
    action: string,
    identity: RepoIdentity
  ) => Promise<VerifiedManagedRepoProof>;
  initializeRepoState: (ctx: CallContext, identity: RepoIdentity) => Promise<unknown>;
  verifyProvisionedState: (
    ctx: CallContext,
    input: { canonicalAccountId: string; binding: Binding; didMethod: DidMethod }
  ) => Promise<void>;
}

export const AtprotoProvisioningService = {
  name: 'atproto-provisioning',

  dependencies: ['keys', 'identitybindings', 'signing', 'atproto-plc-submitter'],

  settings: {
    internalBearerToken: process.env.ACTIVITYPODS_TOKEN || '',
    // Local PDS endpoint for Pod-bound, locally managed AT identities.
    // Defaults to the Pod origin derived from the account's WebID. An explicit
    // override (e.g. when the sidecar is exposed on a different host) is
    // applied uniformly across all locally provisioned accounts.
    localPdsBaseUrl: process.env.APODS_ATPROTO_LOCAL_PDS_BASE_URL || '',
    handleDomain: process.env.APODS_ATPROTO_HANDLE_DOMAIN || '',
    plcDirectoryUrl: resolvePlcDirectory(),
    // Allow mock-mode DID creation (sha256-derived did:plc, did:web with
    // dev-only TLDs). MUST be false in production environments where DIDs
    // need to be resolvable on plc.directory or via real DNS+HTTPS.
    allowMockAtprotoIdentity: allowMockAtprotoIdentity(),
    // On by default; APODS_ATPROTO_ENABLE_PLC_SUBMISSION=false is the escape hatch.
    plcSubmissionEnabled: plcSubmissionEnabled()
  },

  actions: {
    provisionForAccount: {
      params: {
        canonicalAccountId: 'string|min:1',
        webId: 'string|min:1',
        requestedHandle: { type: 'string', optional: true },
        activityPubActorId: { type: 'string', optional: true },
        activityPubHandle: { type: 'string', optional: true },
        didMethod: { type: 'enum', values: ['plc', 'web'], default: 'plc' },
        profile: {
          type: 'object',
          optional: true,
          props: {
            displayName: { type: 'string', optional: true },
            summary: { type: 'string', optional: true }
          }
        },
        force: { type: 'boolean', optional: true, default: false }
      },
      async handler(this: ProvisioningServiceThis, ctx: ProvisioningContext) {
        // This direct Moleculer action is also an identity-minting entry
        // point, even when neither HTTP signup facade is called. Apply the
        // current production release fuse BEFORE any binding lookup, key
        // generation, PLC submission or other irreversible side effect.
        if (!atprotoProvisioningReleased()) {
          throw new MoleculerError(
            'Managed ATProto repository creation is not released for new accounts',
            503,
            'ATPROTO_PDS_REPOSITORY_NOT_READY',
            { retryable: false }
          );
        }
        const { canonicalAccountId, webId, requestedHandle, activityPubActorId, activityPubHandle, didMethod, force } =
          ctx.params;

        if (canonicalAccountId !== webId) {
          throw new MoleculerError(
            'Current AT provisioning path requires canonicalAccountId to equal webId',
            400,
            'CANONICAL_ACCOUNT_ID_WEBID_MISMATCH'
          );
        }

        const existing = await ctx.call<Binding | null | undefined>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId
        });

        if (existing?.status === MOVING_IN_STATUS) {
          throw new MoleculerError(
            'This account is moving in with an identity of its own',
            409,
            'ATPROTO_MOVE_IN_PROGRESS',
            { canonicalAccountId }
          );
        }

        if (existing && force && didMethod === 'plc' && this.settings.plcSubmissionEnabled) {
          throw new MoleculerError(
            'Forced PLC reprovisioning is unsafe for an existing identity; use explicit repair/rotation tooling instead.',
            409,
            'ATPROTO_PLC_FORCE_REPROVISION_REFUSED',
            { canonicalAccountId, existingDid: existing.atprotoDid || null }
          );
        }

        // A managed binding with no DID, handle or keys has no ATProto
        // identity yet (for example one whose linked external account was
        // detached when account linking was retired). Provision it like a
        // new account instead of refusing it as an incomplete identity.
        if (existing && !force && !this._isUnprovisionedManagedBinding(existing)) {
          if (this._isRecoverablePlcProvisioningBinding(existing, didMethod)) {
            const recovered = await this._completePendingPlcProvisioning(ctx, {
              canonicalAccountId,
              webId,
              binding: existing
            });
            return recovered;
          }

          if (!existing.atprotoDid || !existing.atprotoHandle) {
            throw new MoleculerError(
              'Existing AT identity binding is incomplete and cannot be completed under current configuration',
              503,
              'ATPROTO_PROVISIONING_INCOMPLETE',
              {
                canonicalAccountId,
                hasDid: Boolean(existing.atprotoDid),
                hasHandle: Boolean(existing.atprotoHandle),
                plcSubmissionEnabled: this.settings.plcSubmissionEnabled
              }
            );
          }

          // A binding bootstrapped with the old placeholder (development data from before the repository service) has
          // no repository: give it a real genesis commit.
          if (
            !existing.repoInitialized ||
            !existing.repoRootCid ||
            !existing.repoRev ||
            existing.repoRootCid === 'bafyreigenesisplaceholder'
          ) {
            await this.initializeRepoState(ctx, {
              canonicalAccountId,
              did: existing.atprotoDid,
              handle: existing.atprotoHandle
            });
          }

          // Backfill Pod-bound PDS URL on existing local-managed bindings
          // that predate this policy. Source: 'external' bindings are left
          // untouched so external linkage is preserved.
          const isLocalManaged = existing.atprotoSource !== 'external' && existing.atprotoManaged !== false;
          const expectedPdsUrl = this._resolveLocalPdsUrl(webId);
          if (isLocalManaged && expectedPdsUrl && !existing.atprotoPdsUrl) {
            await ctx.call('identitybindings.upsert', {
              canonicalAccountId,
              webId,
              atprotoPdsUrl: expectedPdsUrl
            });
          }

          const refreshed = await ctx.call<Binding | null | undefined>('identitybindings.getByCanonicalAccountId', {
            canonicalAccountId
          });

          await this.verifyProvisionedState(ctx, {
            canonicalAccountId,
            binding: refreshed || existing,
            didMethod
          });

          return {
            did: (refreshed || existing).atprotoDid,
            handle: (refreshed || existing).atprotoHandle,
            atSigningKeyRef: (refreshed || existing).atSigningKeyRef,
            atRotationKeyRef: (refreshed || existing).atRotationKeyRef,
            atprotoPdsUrl: (refreshed || existing).atprotoPdsUrl || null,
            repoInitialized: Boolean((refreshed || existing).repoInitialized),
            createdAt: (refreshed || existing).createdAt || new Date().toISOString()
          };
        }

        const { commitKeyRef, rotationKeyRef } = await this._generateAtprotoKeys(ctx, webId);

        const atprotoHandle = await this.resolveHandle({
          usernameHint: requestedHandle,
          canonicalAccountId,
          webId
        });

        const localPdsUrl = this._resolveLocalPdsUrl(webId);
        if (!localPdsUrl) {
          throw new MoleculerError(
            'Unable to derive local PDS URL for Pod-bound AT identity',
            500,
            'ATPROTO_LOCAL_PDS_URL_UNRESOLVED'
          );
        }

        if (didMethod === 'plc' && this.settings.plcSubmissionEnabled) {
          await this._writeProvisionalAtprotoBinding(ctx, {
            canonicalAccountId,
            webId,
            activityPubActorId,
            activityPubHandle,
            atprotoHandle,
            localPdsUrl,
            commitKeyRef,
            rotationKeyRef
          });
        }

        const atprotoDid =
          didMethod === 'plc'
            ? await this.createPlcDid(ctx, {
                canonicalAccountId,
                webId,
                handle: atprotoHandle,
                commitKeyRef,
                rotationKeyRef,
                pdsEndpoint: localPdsUrl
              })
            : await this.createDidWeb(ctx, {
                canonicalAccountId,
                webId,
                handle: atprotoHandle
              });

        await ctx.call('identitybindings.upsert', {
          canonicalAccountId,
          webId,
          activityPubActorId,
          activityPubHandle,
          atprotoDid,
          atprotoHandle,
          atprotoSource: 'local',
          atprotoManaged: true,
          atprotoPdsUrl: localPdsUrl,
          atSigningKeyRef: commitKeyRef,
          atRotationKeyRef: rotationKeyRef,
          status: 'active'
        });

        await this.initializeRepoState(ctx, {
          canonicalAccountId,
          did: atprotoDid,
          handle: atprotoHandle
        });

        const binding = await ctx.call<Binding>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId
        });

        await this.verifyProvisionedState(ctx, {
          canonicalAccountId,
          binding,
          didMethod
        });

        return {
          did: binding.atprotoDid,
          handle: binding.atprotoHandle,
          atSigningKeyRef: binding.atSigningKeyRef,
          atRotationKeyRef: binding.atRotationKeyRef,
          atprotoPdsUrl: binding.atprotoPdsUrl || null,
          repoInitialized: Boolean(binding.repoInitialized),
          createdAt: binding.createdAt || new Date().toISOString()
        };
      }
    },

    /**
     * First step of an account that moves here with its DID (lib/atproto-move-in.mts): keys of its own, a handle and an
     * empty repository, all under a DID that still names the old server. Nothing is announced and no DID is made.
     *
     * The caller must have proven that the person controls `did`; nothing here checks it. `keepHandle` is a handle the
     * person brings (their own domain, which has to name `did` now); without it the account gets a name of this server.
     * Repeating the call for the same DID goes on where it stopped.
     */
    prepareMoveIn: {
      params: {
        canonicalAccountId: 'string|min:1',
        webId: 'string|min:1',
        did: { type: 'string', min: 1, max: 2048 },
        keepHandle: { type: 'string', optional: true },
        requestedHandle: { type: 'string', optional: true },
        activityPubActorId: { type: 'string', optional: true },
        activityPubHandle: { type: 'string', optional: true }
      },
      async handler(this: ProvisioningServiceThis, ctx: MoveInContext<PrepareMoveInParams>) {
        if (!atprotoProvisioningReleased()) {
          throw new MoleculerError(
            'Managed ATProto repository creation is not released for new accounts',
            503,
            'ATPROTO_PDS_REPOSITORY_NOT_READY',
            { retryable: false }
          );
        }
        const { canonicalAccountId, webId, did, keepHandle, requestedHandle } = ctx.params;
        if (canonicalAccountId !== webId) {
          throw new MoleculerError(
            'Current AT provisioning path requires canonicalAccountId to equal webId',
            400,
            'CANONICAL_ACCOUNT_ID_WEBID_MISMATCH'
          );
        }
        if (!/^did:plc:[a-z2-7]{24}$/.test(did)) {
          throw new MoleculerError('Only a did:plc account can move in', 400, 'ATPROTO_MOVE_IN_DID_UNSUPPORTED');
        }
        const existing = await ctx.call<Binding | null | undefined>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId
        });
        const resuming = existing?.status === MOVING_IN_STATUS && existing.atprotoDid === did;
        if (!resuming) {
          if (existing && !this._isUnprovisionedManagedBinding(existing)) {
            throw new MoleculerError(
              'This account already has an ATProto identity',
              409,
              'ATPROTO_IDENTITY_ALREADY_PROVISIONED',
              { canonicalAccountId }
            );
          }
          const holder = await ctx.call<Binding | null | undefined>('identitybindings.getByDid', { atprotoDid: did });
          if (holder && holder.webId !== webId) {
            throw new MoleculerError('This identity already has an account here', 409, 'ATPROTO_DID_ALREADY_HOSTED');
          }
          const localPdsUrl = this._resolveLocalPdsUrl(webId);
          if (!localPdsUrl) {
            throw new MoleculerError(
              'Unable to derive local PDS URL for Pod-bound AT identity',
              500,
              'ATPROTO_LOCAL_PDS_URL_UNRESOLVED'
            );
          }
          const atprotoHandle = keepHandle
            ? await this._provenOwnHandle(ctx, keepHandle, did)
            : await this.resolveHandle({ usernameHint: requestedHandle, canonicalAccountId, webId });
          const named = await ctx.call<Binding | null | undefined>('identitybindings.getByHandle', { atprotoHandle });
          if (named && named.webId !== webId) {
            throw new MoleculerError('This handle belongs to another account here', 409, 'ATPROTO_HANDLE_TAKEN');
          }
          const { commitKeyRef, rotationKeyRef } = await this._generateAtprotoKeys(ctx, webId);
          await ctx.call('identitybindings.upsert', {
            canonicalAccountId,
            webId,
            activityPubActorId: ctx.params.activityPubActorId,
            activityPubHandle: ctx.params.activityPubHandle,
            atprotoDid: did,
            atprotoHandle,
            atprotoSource: 'local',
            atprotoManaged: true,
            atprotoPdsUrl: localPdsUrl,
            atSigningKeyRef: commitKeyRef,
            atRotationKeyRef: rotationKeyRef,
            status: MOVING_IN_STATUS
          });
        }
        await callRepo(this.broker, ctx, 'beginImport', { did, canonicalAccountId });
        const binding = await ctx.call<Binding>('identitybindings.getByCanonicalAccountId', { canonicalAccountId });
        return { did, handle: binding.atprotoHandle, atprotoPdsUrl: binding.atprotoPdsUrl, movingIn: true };
      }
    },

    /** The handle this server gives the account, from its username. It stays theirs while they use a domain of their own. */
    serverHandle: {
      params: { webId: 'string|min:1' },
      async handler(this: ProvisioningServiceThis, ctx: { params: { webId: string } }) {
        const { webId } = ctx.params;
        return this.resolveHandle({ canonicalAccountId: webId, webId });
      }
    },

    /**
     * Last step: once the DID names this server and this account's key here, announce the account and make it active.
     * Refused before that, so an account is never live in two places by our doing. Safe to repeat.
     */
    completeMoveIn: {
      params: { canonicalAccountId: 'string|min:1' },
      async handler(this: ProvisioningServiceThis, ctx: MoveInContext<{ canonicalAccountId: string }>) {
        const { canonicalAccountId } = ctx.params;
        const binding = await ctx.call<Binding | null | undefined>('identitybindings.getByCanonicalAccountId', {
          canonicalAccountId
        });
        const did = binding?.atprotoDid;
        if (!binding || !did || (binding.status !== MOVING_IN_STATUS && binding.status !== 'active')) {
          throw new MoleculerError('This account is not moving in', 409, 'ATPROTO_NOT_MOVING_IN');
        }
        if (binding.status === MOVING_IN_STATUS) {
          await ctx.call('atproto-plc-identity.assertNamesThisServer', { canonicalAccountId, did });
          const handle = binding.atprotoHandle;
          const head = await callRepo<RepoHeadResult>(this.broker, ctx, 'activateRepo', {
            did,
            ...(handle ? { handle } : {})
          });
          // One write: the account is active only together with the repository head it was activated at.
          await ctx.call('identitybindings.upsert', {
            canonicalAccountId,
            webId: binding.webId,
            status: 'active',
            repoInitialized: true,
            repoRootCid: head.cid,
            repoRev: head.rev
          });
        }
        return { did, handle: binding.atprotoHandle, active: true };
      }
    }
  },

  methods: {
    _buildKeyMeta(webId: string) {
      const parsed = new URL(webId);
      const dataset = parsed.pathname.split('/').filter(Boolean)[0] || 'default';
      return {
        dataset,
        webId
      };
    },

    /** A commit key and a rotation key for the account, kept by the key service. */
    async _generateAtprotoKeys(this: ProvisioningServiceThis, ctx: CallContext, webId: string) {
      const keyMeta = this._buildKeyMeta(webId);
      const generate = () =>
        ctx.call<GeneratedKey | null | undefined>(
          'keys.generateSecp256k1Key',
          { webId, attachToWebId: false, publishKey: false },
          { meta: keyMeta }
        );
      const commitKey = await generate();
      const rotationKey = await generate();

      if (!commitKey?.keyRef || !rotationKey?.keyRef) {
        throw new MoleculerError('AT key generation failed to return key refs', 500, 'ATPROTO_KEY_GENERATION_FAILED');
      }

      if (commitKey.keyRef === rotationKey.keyRef) {
        throw new MoleculerError('Commit signing key and rotation key must be distinct', 500, 'ATPROTO_KEY_COLLISION');
      }
      return { commitKeyRef: commitKey.keyRef, rotationKeyRef: rotationKey.keyRef };
    },

    _signingCallMeta(this: ProvisioningServiceThis) {
      if (!this.settings.internalBearerToken) return {};
      return {
        meta: {
          $headers: {
            authorization: `Bearer ${this.settings.internalBearerToken}`
          }
        }
      };
    },

    _isUnprovisionedManagedBinding(binding: Binding | null | undefined) {
      return Boolean(
        binding &&
        binding.atprotoSource !== 'external' &&
        binding.atprotoManaged !== false &&
        !binding.atprotoDid &&
        !binding.atprotoHandle &&
        !binding.atSigningKeyRef &&
        !binding.atRotationKeyRef &&
        !binding.repoInitialized &&
        !binding.repoProjectionFence &&
        // A suspended or deactivated account is not given a new identity.
        binding.status !== 'suspended' &&
        binding.status !== 'deactivated'
      );
    },

    _isRecoverablePlcProvisioningBinding(
      this: ProvisioningServiceThis,
      binding: Binding | null | undefined,
      didMethod: DidMethod
    ) {
      return Boolean(
        didMethod === 'plc' &&
        this.settings.plcSubmissionEnabled &&
        binding &&
        !binding.atprotoDid &&
        binding.atprotoHandle &&
        binding.atSigningKeyRef &&
        binding.atRotationKeyRef
      );
    },

    async _writeProvisionalAtprotoBinding(
      ctx: CallContext,
      {
        canonicalAccountId,
        webId,
        activityPubActorId,
        activityPubHandle,
        atprotoHandle,
        localPdsUrl,
        commitKeyRef,
        rotationKeyRef
      }: ProvisionalBindingInput
    ) {
      await ctx.call('identitybindings.upsert', {
        canonicalAccountId,
        webId,
        activityPubActorId,
        activityPubHandle,
        atprotoHandle,
        atprotoSource: 'local',
        atprotoManaged: true,
        atprotoPdsUrl: localPdsUrl,
        atSigningKeyRef: commitKeyRef,
        atRotationKeyRef: rotationKeyRef,
        status: 'pending-plc'
      });
    },

    async _completePendingPlcProvisioning(
      this: ProvisioningServiceThis,
      ctx: CallContext,
      { canonicalAccountId, webId, binding }: { canonicalAccountId: string; webId: string; binding: Binding }
    ) {
      const localPdsUrl = binding.atprotoPdsUrl || this._resolveLocalPdsUrl(webId);
      if (!localPdsUrl) {
        throw new MoleculerError(
          'Unable to derive local PDS URL for pending PLC identity',
          500,
          'ATPROTO_LOCAL_PDS_URL_UNRESOLVED'
        );
      }

      const atprotoDid = await this.createPlcDid(ctx, {
        canonicalAccountId,
        webId,
        handle: binding.atprotoHandle as string,
        commitKeyRef: binding.atSigningKeyRef as string,
        rotationKeyRef: binding.atRotationKeyRef as string,
        pdsEndpoint: localPdsUrl
      });

      await ctx.call('identitybindings.upsert', {
        canonicalAccountId,
        webId,
        atprotoDid,
        atprotoHandle: binding.atprotoHandle,
        atprotoSource: 'local',
        atprotoManaged: true,
        atprotoPdsUrl: localPdsUrl,
        atSigningKeyRef: binding.atSigningKeyRef,
        atRotationKeyRef: binding.atRotationKeyRef,
        status: 'active'
      });

      await this.initializeRepoState(ctx, {
        canonicalAccountId,
        did: atprotoDid,
        handle: binding.atprotoHandle
      });

      const refreshed = await ctx.call<Binding>('identitybindings.getByCanonicalAccountId', {
        canonicalAccountId
      });

      await this.verifyProvisionedState(ctx, {
        canonicalAccountId,
        binding: refreshed,
        didMethod: 'plc'
      });

      return {
        did: refreshed.atprotoDid,
        handle: refreshed.atprotoHandle,
        atSigningKeyRef: refreshed.atSigningKeyRef,
        atRotationKeyRef: refreshed.atRotationKeyRef,
        atprotoPdsUrl: refreshed.atprotoPdsUrl || null,
        repoInitialized: Boolean(refreshed.repoInitialized),
        createdAt: refreshed.createdAt || new Date().toISOString()
      };
    },

    /**
     * Derive the local PDS URL for a Pod-bound AT identity.
     *
     * Policy: a locally managed AT identity is bound 1:1 to the Pod that
     * hosts the WebID. The PDS endpoint therefore lives at the WebID's
     * origin (scheme + host + port). An explicit override via
     * APODS_ATPROTO_LOCAL_PDS_BASE_URL takes precedence (used when the
     * sidecar is exposed on a different public host).
     */
    _resolveLocalPdsUrl(this: ProvisioningServiceThis, webId: string | null | undefined) {
      const override = (this.settings.localPdsBaseUrl || '').trim();
      if (override) {
        try {
          const u = new URL(override);
          return `${u.protocol}//${u.host}`;
        } catch (_) {
          return '';
        }
      }
      try {
        const u = new URL(webId as string);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
        return `${u.protocol}//${u.host}`;
      } catch {
        return '';
      }
    },

    /**
     * A handle on the person's own domain. The rule that names made here stay under this server's own domain is about
     * names we give out; this one is theirs, and their domain vouches for it.
     */
    async _provenOwnHandle(
      this: ProvisioningServiceThis,
      ctx: Pick<MoveInContext<unknown>, 'call'>,
      ownHandle: string,
      did: string
    ) {
      const { handle, problem } = await ctx.call<{ handle: string; problem: string | null }>(
        'atproto-handle.problemOf',
        { handle: ownHandle, did }
      );
      if (problem) {
        throw new MoleculerError(
          problem === 'invalid' ? 'This name cannot be a handle' : 'The domain does not name this account right now',
          problem === 'unreachable' ? 503 : 409,
          'ATPROTO_HANDLE_NOT_PROVEN',
          { problem, retryable: problem === 'unreachable' }
        );
      }
      return handle;
    },

    async resolveHandle(
      this: ProvisioningServiceThis,
      { usernameHint, canonicalAccountId, webId }: { usernameHint?: string; canonicalAccountId: string; webId: string }
    ) {
      const rawHint = String(usernameHint || '')
        .trim()
        .toLowerCase();
      const candidate = rawHint || this._usernameFromWebId(webId || canonicalAccountId);

      // If caller supplied a syntactically valid hostname (DNS-like), keep it.
      // Otherwise derive from the ActivityPods username. Production should set
      // APODS_ATPROTO_HANDLE_DOMAIN so Alice becomes alice.example.com;
      // development without a domain uses alice.test.
      const handle = HANDLE_HOSTNAME_RE.test(candidate)
        ? candidate
        : `${this._handleLabelFromUsername(candidate)}.${this._effectiveHandleDomain()}`;

      this._assertHandleSpecCompliant(handle);
      this._assertHandleSafeForEnvironment(handle);
      return handle;
    },

    _usernameFromWebId(webId: string) {
      try {
        const parsed = new URL(webId);
        return (parsed.pathname.split('/').filter(Boolean)[0] || '').toLowerCase();
      } catch {
        return String(webId || '')
          .replace(/^https?:\/\//, '')
          .replace(/[^a-zA-Z0-9-]/g, '-')
          .replace(/-+/g, '-')
          .replace(/^-|-$/g, '')
          .toLowerCase();
      }
    },

    _handleLabelFromUsername(username: string) {
      const label = String(username || '')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9-]/g, '-')
        .replace(/-+/g, '-')
        .replace(/^-|-$/g, '');
      if (!label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
        throw new MoleculerError(
          'Unable to derive an AT handle label from username',
          400,
          'ATPROTO_HANDLE_LABEL_INVALID'
        );
      }
      return label;
    },

    _effectiveHandleDomain(this: ProvisioningServiceThis) {
      const domain = String(this.settings.handleDomain || '')
        .trim()
        .toLowerCase()
        .replace(/^\.+|\.+$/g, '');
      if (!domain) return 'test';
      if (!HANDLE_HOSTNAME_RE.test(`placeholder.${domain}`)) {
        throw new MoleculerError(
          'APODS_ATPROTO_HANDLE_DOMAIN must be a valid DNS hostname suffix',
          500,
          'ATPROTO_HANDLE_DOMAIN_INVALID'
        );
      }
      return domain;
    },

    /**
     * Enforce atproto handle syntax (https://atproto.com/specs/handle):
     *   • normalized lowercase
     *   • ≥2 labels, each 1-63 chars, [a-z0-9-] (no leading/trailing hyphen)
     *   • TLD does not start with a digit
     *   • overall length ≤ 244 chars (DNS 253 minus `_atproto.` prefix
     *     so the handle remains resolvable via the DNS TXT method)
     */
    _assertHandleSpecCompliant(handle: unknown) {
      if (typeof handle !== 'string' || handle.length === 0) {
        throw new MoleculerError('Empty AT handle', 400, 'ATPROTO_HANDLE_INVALID_SYNTAX');
      }
      if (handle.length > HANDLE_MAX_LENGTH) {
        throw new MoleculerError(
          `AT handle exceeds ${HANDLE_MAX_LENGTH} chars (DNS TXT resolution limit)`,
          400,
          'ATPROTO_HANDLE_TOO_LONG'
        );
      }
      if (!HANDLE_HOSTNAME_RE.test(handle)) {
        throw new MoleculerError(
          'AT handle does not match atproto handle syntax',
          400,
          'ATPROTO_HANDLE_INVALID_SYNTAX'
        );
      }
    },

    _assertHandleSafeForEnvironment(this: ProvisioningServiceThis, handle: string) {
      // On the verified hosted-staging provider every handle lives under the signed staging handle domain
      // (APODS_ATPROTO_HANDLE_DOMAIN, which the staging authorization's origins.handleDomain pins), where the
      // operator's wildcard DNS points at this provider and /.well-known/atproto-did answers by Host. The rule
      // follows the deployment's mode, not a fresh read of its authorization: the release lock admitted this
      // provisioning on that authorization, which can lapse or be withdrawn before the handle is checked, and a
      // stricter handle rule on a hosted-staging deployment is never wrong.
      if (
        (process.env.NODE_ENV === 'production' && process.env.PAPER_RELEASE_MODE === 'hosted-staging') ||
        paperReleaseMode.isHostedStagingProvider()
      ) {
        const domain = String(process.env.APODS_ATPROTO_HANDLE_DOMAIN || '');
        if (!domain || !handle.endsWith(`.${domain}`) || handle.slice(0, -domain.length - 1).includes('.')) {
          throw new MoleculerError(
            'On hosted staging an AT handle must be one label under the staging handle domain',
            400,
            'ATPROTO_HANDLE_OUTSIDE_STAGING_DOMAIN'
          );
        }
      }
      if (this.settings.allowMockAtprotoIdentity) return;
      const tld = handle.split('.').pop();
      if (RESERVED_DEV_TLDS.has(tld)) {
        throw new MoleculerError(
          `Refusing to mint AT handle with reserved dev TLD ".${tld}" in production`,
          500,
          'ATPROTO_HANDLE_RESERVED_TLD'
        );
      }
    },

    _assertHandleSafeForPlcSubmission(this: ProvisioningServiceThis, handle: string) {
      const directoryUrl = String(this.settings.plcDirectoryUrl || '').replace(/\/+$/, '');
      if (directoryUrl !== 'https://plc.directory') return;
      const tld = handle.split('.').pop();
      if (RESERVED_DEV_TLDS.has(tld)) {
        throw new MoleculerError(
          `Refusing to submit reserved dev handle ".${tld}" to the public PLC directory. Configure APODS_ATPROTO_PLC_DIRECTORY_URL for a sandbox.`,
          500,
          'ATPROTO_PLC_PUBLIC_DIRECTORY_DEV_HANDLE_REFUSED'
        );
      }
    },

    _assertPdsSafeForPlcSubmission(this: ProvisioningServiceThis, pdsEndpoint: string) {
      const directoryUrl = String(this.settings.plcDirectoryUrl || '').replace(/\/+$/, '');
      if (directoryUrl !== 'https://plc.directory') return;
      let parsed: URL;
      try {
        parsed = new URL(pdsEndpoint);
      } catch (_) {
        throw new MoleculerError('PDS endpoint is not a valid URL', 500, 'ATPROTO_PLC_PDS_ENDPOINT_INVALID');
      }
      const tld = parsed.hostname.split('.').pop();
      if (parsed.protocol !== 'https:' || parsed.hostname === 'localhost' || RESERVED_DEV_TLDS.has(tld)) {
        throw new MoleculerError(
          'Refusing to submit a non-public PDS endpoint to the public PLC directory. Configure APODS_ATPROTO_PLC_DIRECTORY_URL for a sandbox.',
          500,
          'ATPROTO_PLC_PUBLIC_DIRECTORY_PDS_REFUSED'
        );
      }
    },

    async createPlcDid(
      this: ProvisioningServiceThis,
      ctx: CallContext,
      { canonicalAccountId, webId, handle, commitKeyRef, rotationKeyRef, pdsEndpoint }: PlcDidInput
    ) {
      if (this.settings.plcSubmissionEnabled) {
        this._assertHandleSafeForPlcSubmission(handle);
        if (!pdsEndpoint) {
          throw new MoleculerError(
            'Real did:plc provisioning requires a PDS endpoint',
            500,
            'ATPROTO_PLC_PDS_ENDPOINT_MISSING'
          );
        }
        this._assertPdsSafeForPlcSubmission(pdsEndpoint);

        const enqueue = await ctx.call<PlcEnqueueResult>('atproto-plc-submitter.buildAndEnqueue', {
          canonicalAccountId,
          handle,
          pdsEndpoint
        });

        const submitted = await ctx.call<PlcSubmitResult>('atproto-plc-submitter.submit', {
          canonicalAccountId
        });

        if (submitted.status !== 'confirmed') {
          throw new MoleculerError(
            'did:plc genesis operation was queued but not confirmed by the PLC directory',
            503,
            'ATPROTO_PLC_SUBMISSION_PENDING',
            {
              did: enqueue.did,
              status: submitted.status,
              attempts: submitted.attempts || submitted.state?.attempts || 0,
              nextAttemptAt: submitted.nextAttemptAt || null,
              lastError: submitted.lastError || null
            }
          );
        }

        return enqueue.did;
      }

      // NOTE: This is a deterministic local placeholder, NOT a real PLC
      // genesis operation. Real did:plc requires a signed genesis op
      // submitted to https://plc.directory. Gate behind mock-identity flag
      // so production deployments fail fast rather than minting unresolvable
      // DIDs.
      if (!this.settings.allowMockAtprotoIdentity) {
        throw new MoleculerError(
          'Mock did:plc generation is disabled. Configure a real PLC submission path or set APODS_ATPROTO_ALLOW_MOCK_IDENTITY=true (non-prod only).',
          500,
          'ATPROTO_PLC_GENESIS_NOT_IMPLEMENTED'
        );
      }
      const hash = crypto
        .createHash('sha256')
        .update(`${canonicalAccountId}|${webId}|${handle}|${commitKeyRef}|${rotationKeyRef}`)
        .digest();

      return `did:plc:${base32LowerEncode(hash).slice(0, 24)}`;
    },

    async createDidWeb(this: ProvisioningServiceThis, _ctx: CallContext, { handle }: { handle: string }) {
      // Per atproto did:web spec, the DID identifier is a hostname that
      // serves /.well-known/did.json over HTTPS. Refuse to construct one
      // for a non-hostname or reserved dev TLD in production.
      if (!HANDLE_HOSTNAME_RE.test(handle)) {
        throw new MoleculerError('did:web requires a hostname-shaped handle', 500, 'ATPROTO_DID_WEB_INVALID_HANDLE');
      }
      this._assertHandleSafeForEnvironment(handle);
      return `did:web:${handle}`;
    },

    _requiresVerifiedManagedRepo() {
      // The disposable managed-repository proof (a non-activated candidate) is
      // used only where a test asks for it. A locked production deployment
      // never reaches here (the release lock refuses first); a released one
      // (hosted staging) uses the real per-Pod repository service, whose
      // genesis is signed and read back with verifyRepoCar.
      return (
        (process.env.NODE_ENV === 'production' && !atprotoProvisioningReleased()) ||
        process.env.APODS_ATPROTO_REQUIRE_VERIFIED_REPO === 'true'
      );
    },

    async _trustedManagedRepositoryProof(
      this: ProvisioningServiceThis,
      ctx: CallContext,
      action: string,
      { canonicalAccountId, did, handle }: RepoIdentity
    ) {
      // The provider-owned service factory is intentionally fixture-only. A
      // production env toggle may NEVER register it or unlock a fake PDS.
      // Only the disposable integration suite can exercise this contract.
      const capability = process.env.APODS_ATPROTO_MANAGED_REPO_CAPABILITY;
      if (
        process.env.NODE_ENV !== 'test' ||
        process.env.ATPROTO_REPO_PROOF_DISPOSABLE !== 'confirmed' ||
        process.env.APODS_ATPROTO_REQUIRE_VERIFIED_REPO !== 'true' ||
        typeof capability !== 'string' ||
        capability.length < 32
      ) {
        throw new MoleculerError(
          'Verified managed repository authority has not been released',
          503,
          'ATPROTO_REPO_PROOF_UNAVAILABLE'
        );
      }
      let evidence: unknown;
      try {
        // ctx.call preserves the atproto-provisioning service as caller.
        // Only this exact provider action receives the one-purpose secret.
        // The receiving adapter creates fresh broker contexts for its
        // signing/PLC calls and never forwards the capability downstream.
        evidence = await ctx.call(
          action,
          { canonicalAccountId, did, handle },
          {
            meta: { providerRepoCapability: capability }
          }
        );
      } catch {
        throw new MoleculerError(
          'Signed managed repository authority is unavailable',
          503,
          'ATPROTO_REPO_PROOF_UNAVAILABLE'
        );
      }
      try {
        return requireVerifiedManagedRepoProof({
          canonicalAccountId,
          did,
          expectedPdsOrigin: this._resolveLocalPdsUrl(canonicalAccountId),
          proof: evidence
        });
      } catch {
        throw new MoleculerError(
          'Signed managed repository evidence is incomplete or inconsistent',
          503,
          'ATPROTO_REPO_PROOF_INVALID'
        );
      }
    },

    async initializeRepoState(
      this: ProvisioningServiceThis,
      ctx: CallContext,
      { canonicalAccountId, did, handle }: RepoIdentity
    ) {
      // Fail before any helper, provider RPC, RDF write or optional test flag.
      // Open only where the release lock is (hosted staging); production stays locked.
      if (!atprotoProvisioningReleased()) {
        throw new MoleculerError(
          'Verified ATProto PDS repository bootstrap is unavailable',
          503,
          'ATPROTO_PDS_REPOSITORY_NOT_READY',
          { retryable: false }
        );
      }
      if (this._requiresVerifiedManagedRepo()) {
        const proof = await this._trustedManagedRepositoryProof(ctx, 'atproto-managed-repository.bootstrapAndVerify', {
          canonicalAccountId,
          did,
          handle
        });
        // This is ONLY a disposable integration path. The protected
        // generation-CAS PG->Jena writer, not this legacy upsert, must
        // commit the final production readiness projection.
        await ctx.call('identitybindings.upsertRepoBootstrap', {
          canonicalAccountId,
          did,
          handle,
          repoInitialized: true,
          rootCid: proof.rootCid,
          rev: proof.rev
        });
        return {
          ok: true,
          canonicalAccountId,
          did,
          handle,
          rootCid: proof.rootCid,
          rev: proof.rev
        };
      }

      // The Pod's real repository: a signed genesis commit in the atproto-repo shard that owns the DID, read back and
      // verified (verifyRepoCar) by that service before it answers. Production stays locked above, except hosted staging.
      if (typeof did !== 'string' || !did) {
        throw new MoleculerError('Repository bootstrap needs a DID', 500, 'ATPROTO_BINDING_INVALID');
      }
      const head = await callRepo<RepoHeadResult>(this.broker, ctx, 'createRepo', {
        did,
        canonicalAccountId,
        ...(handle ? { handle } : {})
      });
      await ctx.call('identitybindings.upsertRepoBootstrap', {
        canonicalAccountId,
        did,
        handle,
        repoInitialized: true,
        rootCid: head.cid,
        rev: head.rev
      });

      return {
        ok: true,
        canonicalAccountId,
        did,
        handle,
        rootCid: head.cid,
        rev: head.rev
      };
    },

    async verifyProvisionedState(
      this: ProvisioningServiceThis,
      ctx: CallContext,
      { canonicalAccountId, binding, didMethod }: { canonicalAccountId: string; binding: Binding; didMethod: DidMethod }
    ) {
      // No production readiness may depend on a synthetic provider fixture.
      // Hosted staging verifies against the real repository service below.
      if (!atprotoProvisioningReleased()) {
        throw new MoleculerError(
          'Verified ATProto PDS repository readiness is unavailable',
          503,
          'ATPROTO_PDS_REPOSITORY_NOT_READY',
          { retryable: false }
        );
      }
      // Reject missing and fixture-only repository evidence before treating
      // the binding as ready. Preserve the verification path for pre-existing
      // accounts with actual repository metadata; migrations are separate.
      const placeholderRepo =
        !binding?.repoInitialized ||
        !binding?.repoRootCid ||
        !binding?.repoRev ||
        binding.repoRootCid === 'bafyreigenesisplaceholder' ||
        binding.repoRev === '0';
      if (this._requiresVerifiedManagedRepo()) {
        if (
          placeholderRepo ||
          binding.webId !== canonicalAccountId ||
          binding.activityPubActorId !== canonicalAccountId ||
          binding.atprotoSource !== 'local' ||
          binding.atprotoManaged !== true
        ) {
          throw new MoleculerError(
            'A complete locally managed signed repository is required',
            503,
            'ATPROTO_PDS_REPOSITORY_NOT_READY'
          );
        }
        // Re-read the cryptographically verified PG head after the binding
        // write. Do not confuse matching metadata with an authoritative
        // signed commit, current DID key, outbox and provider identity.
        const proof = await this._trustedManagedRepositoryProof(ctx, 'atproto-managed-repository.verifyReady', {
          canonicalAccountId,
          did: binding.atprotoDid,
          handle: binding.atprotoHandle
        });
        if (
          proof.rootCid !== binding.repoRootCid ||
          proof.rev !== binding.repoRev ||
          proof.pdsOrigin !== binding.atprotoPdsUrl
        ) {
          throw new MoleculerError(
            'Protected identity binding differs from the signed repository',
            503,
            'ATPROTO_REPO_BINDING_MISMATCH'
          );
        }
      }
      if (!binding?.atSigningKeyRef || !binding?.atRotationKeyRef) {
        throw new MoleculerError('Identity binding is missing AT key refs', 500, 'ATPROTO_BINDING_INVALID');
      }

      if (!binding?.atprotoDid || !binding?.atprotoHandle) {
        throw new MoleculerError('Identity binding is missing DID or handle', 500, 'ATPROTO_BINDING_INVALID');
      }

      if (!binding?.repoInitialized || !binding?.repoRootCid || !binding?.repoRev) {
        throw new MoleculerError(
          'Identity binding is missing repo bootstrap state',
          500,
          'ATPROTO_REPO_BOOTSTRAP_INVALID'
        );
      }

      const signingMeta = this._signingCallMeta();

      await ctx.call(
        'signing.getAtprotoPublicKey',
        {
          canonicalAccountId,
          purpose: 'commit'
        },
        signingMeta
      );

      await ctx.call(
        'signing.getAtprotoPublicKey',
        {
          canonicalAccountId,
          purpose: 'rotation'
        },
        signingMeta
      );

      if (didMethod === 'plc' && !binding.atprotoDid.startsWith('did:plc:')) {
        throw new MoleculerError(
          'Provisioned DID does not match requested did:plc method',
          500,
          'ATPROTO_DID_METHOD_MISMATCH'
        );
      }

      if (didMethod === 'web' && !binding.atprotoDid.startsWith('did:web:')) {
        throw new MoleculerError(
          'Provisioned DID does not match requested did:web method',
          500,
          'ATPROTO_DID_METHOD_MISMATCH'
        );
      }

      // Pod-bound PDS policy: for locally managed bindings, the PDS URL must
      // be present and must match the Pod origin (or configured override).
      const isLocalManaged = binding.atprotoSource !== 'external' && binding.atprotoManaged !== false;
      if (isLocalManaged) {
        const expectedPdsUrl = this._resolveLocalPdsUrl(binding.webId);
        if (!binding.atprotoPdsUrl) {
          throw new MoleculerError(
            'Local-managed identity binding is missing atprotoPdsUrl',
            500,
            'ATPROTO_LOCAL_PDS_URL_MISSING'
          );
        }
        if (expectedPdsUrl && binding.atprotoPdsUrl !== expectedPdsUrl) {
          throw new MoleculerError(
            'Local-managed identity binding PDS URL does not match Pod origin',
            500,
            'ATPROTO_LOCAL_PDS_URL_DRIFT'
          );
        }
        // Read the repository back: the whole CAR must verify against the DID's commit key, and its head can only
        // have moved forward from the bootstrap revision the binding recorded.
        if (!this._requiresVerifiedManagedRepo()) {
          const verified = await callRepo<RepoHeadResult>(this.broker, ctx, 'verifyRepo', { did: binding.atprotoDid });
          if (typeof verified?.rev !== 'string' || verified.rev < binding.repoRev) {
            throw new MoleculerError(
              'Repository read-back does not match the identity binding',
              500,
              'ATPROTO_REPO_BINDING_MISMATCH'
            );
          }
        }
      }
    }
  },

  /**
   * Deployment alignment self-check.
   *
   * The Pod-bound PDS URL persisted on every identity binding must be
   * reachable by remote AT clients. Two env knobs are involved:
   *
   *   • APODS_ATPROTO_LOCAL_PDS_BASE_URL  (this service)
   *   • AT_PDS_HOSTNAME                   (fedify-sidecar)
   *
   * If both are unset we fall back to the WebID origin (SEMAPPS_HOME_URL
   * derived). At startup we resolve and log the effective endpoint, and in
   * production we hard-fail on common misconfigurations:
   *   • non-https scheme
   *   • path/userinfo/query/fragment present in the override
   *   • host with a reserved dev TLD (.test, .localhost, etc.)
   * so that ops finds out before the first signup, not after.
   */
  async started(this: ProvisioningServiceThis) {
    const sample = process.env.SEMAPPS_HOME_URL || 'http://localhost:3000';
    const effective = this._resolveLocalPdsUrl(sample);
    const isProd = process.env.NODE_ENV === 'production';

    if (!effective) {
      const msg = `[atproto-provisioning] cannot resolve local PDS URL (override=${this.settings.localPdsBaseUrl || '<unset>'}, sample=${sample})`;
      if (isProd) {
        throw new MoleculerError(msg, 500, 'ATPROTO_LOCAL_PDS_URL_UNRESOLVED');
      }
      this.logger.warn(msg);
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(effective);
    } catch (_) {
      throw new MoleculerError(
        `[atproto-provisioning] resolved PDS URL is not a valid URL: ${effective}`,
        500,
        'ATPROTO_LOCAL_PDS_URL_INVALID'
      );
    }

    if (
      parsed.username ||
      parsed.password ||
      parsed.search ||
      parsed.hash ||
      (parsed.pathname && parsed.pathname !== '/')
    ) {
      throw new MoleculerError(
        `[atproto-provisioning] PDS URL must contain only scheme + host (+ optional port). Got: ${effective}`,
        500,
        'ATPROTO_LOCAL_PDS_URL_NOT_ORIGIN'
      );
    }

    const tld = parsed.hostname.split('.').pop();
    if (isProd && !this.settings.allowMockAtprotoIdentity) {
      if (parsed.protocol !== 'https:') {
        throw new MoleculerError(
          `[atproto-provisioning] PDS URL must use https:// in production. Got: ${effective}`,
          500,
          'ATPROTO_PDS_NOT_HTTPS'
        );
      }
      if (RESERVED_DEV_TLDS.has(tld) || parsed.hostname === 'localhost') {
        throw new MoleculerError(
          `[atproto-provisioning] PDS URL host has reserved dev TLD ".${tld}" in production. Got: ${effective}`,
          500,
          'ATPROTO_PDS_RESERVED_TLD'
        );
      }
    }

    this.logger.info(
      `[atproto-provisioning] effective PDS endpoint = ${effective} (mockIdentity=${this.settings.allowMockAtprotoIdentity}, didMethod-default=plc)`
    );
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoProvisioningService;
