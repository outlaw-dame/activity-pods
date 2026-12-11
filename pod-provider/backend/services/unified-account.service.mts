import moleculer from 'moleculer';
import { assertUnifiedRequest, assertUnifiedResult } from '../utils/unified-identity-policy.mts';
import type { UnifiedIdentityProtocols } from '../utils/unified-identity-policy.mts';

const { MoleculerError } = moleculer.Errors;

/** An error as Moleculer, the identity policy or a called action throws it. */
interface ErrorLike {
  message: string;
  code?: unknown;
  type?: string;
}
/** A profile, as unified-account.create receives it. */
interface Profile {
  displayName: string;
  summary?: string;
}
/** The parameters of unified-account.create. */
interface UnifiedAccountParams {
  username: string;
  email?: string;
  password: string;
  profile: Profile;
  solid?: { enabled?: boolean };
  activitypub?: { enabled?: boolean };
  datasetAdminTicket?: object;
  accountCoordinatorAdmission?: object;
  atproto?: { enabled?: boolean; requestedHandle?: string; didMethod?: 'plc'; force?: boolean };
}
/** The completion evidence of auth.signup, as accounts.create answers it. */
interface SignupEvidence {
  webId: string;
  actorId: string | null;
  activityPubHandle: string | null;
  did: string | null;
  atprotoHandle: string | null;
  atprotoPdsUrl: string | null;
  repoInitialized: boolean;
}
/** A canonical account, as accounts.create answers it. */
interface CanonicalAccount {
  canonicalAccountId: string;
  createdAt?: string;
  signupProvisioning?: SignupEvidence | null;
}
/** A WebID, as webid-provisioning.create answers it. */
interface SolidIdentity {
  webId?: string;
  podBaseUrl?: string;
}
/** An ActivityPub actor, as activitypub-provisioning.provisionForAccount answers it. */
interface ActivityPubIdentity {
  actorId: string;
  handle: string;
  inbox: string;
  outbox: string;
}
/** An ATProto identity, as atproto-provisioning.provisionForAccount answers it or as the signup evidence gives it. */
interface AtprotoIdentity {
  did: string | null;
  handle: string | null;
  repoInitialized?: unknown;
  atprotoPdsUrl?: string | null;
}
/** An identity binding, as identitybindings.getByCanonicalAccountId answers it. */
interface IdentityBinding {
  webId?: string | null;
  activityPubActorId?: string | null;
  atprotoDid?: string | null;
  repoInitialized?: unknown;
  repoRootCid?: string | null;
  repoRev?: string | null;
  atprotoSource?: string;
  atprotoManaged?: unknown;
  atSigningKeyRef?: string | null;
  atRotationKeyRef?: string | null;
  atprotoPdsUrl?: string | null;
}
/** The parts of a Moleculer Context the action reads. */
interface UnifiedAccountContext {
  params: UnifiedAccountParams;
  meta?: { accountProvisioning?: object };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service the action uses. */
interface UnifiedAccountServiceThis {
  logger: { warn: (message: string) => void };
}

export const UnifiedAccountService = {
  name: 'unified-account',

  settings: {
    defaults: {
      enableSolid: true,
      enableActivityPub: true,
      enableAtproto: true,
      atprotoDidMethod: 'plc'
    }
  },

  dependencies: [
    'provider-capabilities',
    'accounts',
    'webid-provisioning',
    'activitypub-provisioning',
    'atproto-provisioning',
    'identitybindings',
    'account-provisioning-state'
  ],

  actions: {
    create: {
      params: {
        username: 'string|min:1',
        email: { type: 'string', optional: true },
        password: 'string|min:8',
        profile: {
          type: 'object',
          props: {
            displayName: 'string|min:1',
            summary: { type: 'string', optional: true }
          }
        },
        solid: {
          type: 'object',
          optional: true,
          props: {
            enabled: { type: 'boolean', optional: true }
          }
        },
        activitypub: {
          type: 'object',
          optional: true,
          props: {
            enabled: { type: 'boolean', optional: true }
          }
        },
        datasetAdminTicket: { type: 'object', optional: true, strict: false },
        accountCoordinatorAdmission: { type: 'object', optional: true, strict: false },
        atproto: {
          type: 'object',
          optional: true,
          props: {
            enabled: { type: 'boolean', optional: true },
            requestedHandle: { type: 'string', optional: true },
            didMethod: { type: 'enum', values: ['plc'], optional: true },
            force: { type: 'boolean', optional: true }
          }
        }
      },
      async handler(this: UnifiedAccountServiceThis, ctx: UnifiedAccountContext) {
        const input = ctx.params;
        let requestedProtocols: UnifiedIdentityProtocols;
        try {
          requestedProtocols = assertUnifiedRequest(input);
        } catch (error) {
          throw new MoleculerError((error as ErrorLike).message, 400, (error as ErrorLike).code as string);
        }

        await ctx.call('provider-capabilities.assertAccountProvisioningGrant', {
          grant: ctx.meta?.accountProvisioning || {},
          requestedProtocols
        });

        const ticket = input.datasetAdminTicket;
        const admission = input.accountCoordinatorAdmission;
        const delegated = process.env.APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE === 'confirmed';
        if ((ticket !== undefined || admission !== undefined) && (!delegated ||
            process.env.NODE_ENV !== 'test' ||
            process.env.APODS_ACCOUNT_COORDINATOR_DISPOSABLE !== 'confirmed')) {
          throw new MoleculerError('Dataset claims are restricted to trusted account coordination',
            503,'ACCOUNT_COORDINATOR_NOT_RELEASED',{retryable:false});
        }
        if (delegated && (!ticket || typeof ticket !== 'object' ||
            !admission || typeof admission !== 'object')) {
          throw new MoleculerError('Signed dataset claim is required before account state creation',
            503,'ACCOUNT_COORDINATOR_CLAIM_REQUIRED',{retryable:false});
        }

        const enableSolid = requestedProtocols.solid;
        const enableActivityPub = requestedProtocols.activitypub;
        const enableAtproto = requestedProtocols.atproto;
        const atprotoDidMethod = 'plc';

        const warnings: string[] = [];
        const failedPhases: string[] = [];

        const provisioning = await ctx.call<{ provisioningId: string }>('account-provisioning-state.begin', {
          username: input.username
        });

        const provisioningId = provisioning.provisioningId;

        let canonical: CanonicalAccount | null = null;
        let solid: SolidIdentity | null = null;
        let activitypub: ActivityPubIdentity | null = null;
        let atproto: AtprotoIdentity | null = null;
        let currentPhase = 'canonical_account';
        // After a signup RPC starts, transport errors cannot rule out
        // committed PLC/PDS side effects. Preserve the account for recovery.
        let signupStarted = false;

        try {
          currentPhase = 'canonical_account';
          await ctx.call('account-provisioning-state.markPhase', {
            provisioningId,
            phase: currentPhase,
            status: 'started'
          });

          signupStarted = true;
          canonical = await ctx.call<CanonicalAccount>('accounts.create', {
            username: input.username,
            email: input.email,
            password: input.password,
            profile: input.profile,
            ...(ticket ? {datasetAdminTicket:ticket,
              accountCoordinatorAdmission:admission} : {})
          });

          await ctx.call('account-provisioning-state.markPhase', {
            provisioningId,
            phase: currentPhase,
            status: 'completed'
          });

          // The accounts adapter has already executed auth.signup. In the
          // real provider that one action provisions AP, did:plc, PDS state
          // and the Solid bootstrap. Do not submit another PLC operation.
          const signupEvidence = canonical.signupProvisioning || null;
          if (signupEvidence && signupEvidence.webId !== canonical.canonicalAccountId) {
            throw new MoleculerError('Signup returned inconsistent account identity', 503, 'UNIFIED_IDENTITY_INCOMPLETE');
          }
          if (process.env.NODE_ENV === 'production' && !signupEvidence) {
            throw new MoleculerError('Authoritative signup completion evidence is missing', 503, 'UNIFIED_IDENTITY_INCOMPLETE');
          }

          if (enableSolid) {
            currentPhase = 'webid';
            await ctx.call('account-provisioning-state.markPhase', {
              provisioningId,
              phase: currentPhase,
              status: 'started'
            });

            solid = await ctx.call<SolidIdentity>('webid-provisioning.create', {
              canonicalAccountId: canonical.canonicalAccountId,
              username: input.username,
              profile: input.profile
            });

            await ctx.call('account-provisioning-state.markPhase', {
              provisioningId,
              phase: currentPhase,
              status: 'completed'
            });
          }

          if (!solid?.webId) {
            throw new MoleculerError('WebID provisioning did not return a webId', 500, 'WEBID_PROVISIONING_FAILED');
          }

          if (canonical.canonicalAccountId !== solid.webId) {
            throw new MoleculerError('Canonical account ID and WebID disagree', 503, 'UNIFIED_IDENTITY_INCOMPLETE');
          }

          if (enableActivityPub) {
            currentPhase = 'activitypub';
            await ctx.call('account-provisioning-state.markPhase', {
              provisioningId,
              phase: currentPhase,
              status: 'started'
            });

            activitypub = await ctx.call<ActivityPubIdentity>('activitypub-provisioning.provisionForAccount', {
              canonicalAccountId: canonical.canonicalAccountId,
              webId: solid.webId,
              username: input.username,
              profile: input.profile
            });

            await ctx.call('account-provisioning-state.markPhase', {
              provisioningId,
              phase: currentPhase,
              status: 'completed'
            });
          }

          if (enableAtproto) {
            currentPhase = 'atproto';
            await ctx.call('account-provisioning-state.markPhase', {
              provisioningId,
              phase: currentPhase,
              status: 'started'
            });

            if (signupEvidence) {
              // Use the DID returned by the authoritative signup path,
              // cross-checking its protected identity binding. A second
              // provisioning call can create duplicate keys or PLC operations.
              const binding = await ctx.call<IdentityBinding | null | undefined>('identitybindings.getByCanonicalAccountId', {
                canonicalAccountId: canonical.canonicalAccountId
              });
              if (!binding || binding.webId !== solid.webId ||
                  binding.activityPubActorId !== activitypub?.actorId ||
                  binding.atprotoDid !== signupEvidence.did ||
                  binding.repoInitialized !== true ||
                  !binding.repoRootCid || !binding.repoRev ||
                  binding.atprotoSource === 'external' ||
                  binding.atprotoManaged === false ||
                  !binding.atSigningKeyRef || !binding.atRotationKeyRef ||
                  !binding.atprotoPdsUrl) {
                throw new MoleculerError('Persisted identity binding is incomplete or inconsistent', 503, 'UNIFIED_IDENTITY_INCOMPLETE');
              }
              atproto = {
                did: signupEvidence.did,
                handle: signupEvidence.atprotoHandle,
                repoInitialized: signupEvidence.repoInitialized === true,
                atprotoPdsUrl: binding.atprotoPdsUrl
              };
            } else {
              // Only the isolated legacy test fixture may need provisioning
              // after the stubbed accounts.create action. Production NEVER
              // takes this path.
              if (process.env.NODE_ENV === 'production') {
                throw new MoleculerError('Signup did not complete AT Protocol provisioning', 503, 'UNIFIED_IDENTITY_INCOMPLETE');
              }
              atproto = await ctx.call<AtprotoIdentity>('atproto-provisioning.provisionForAccount', {
                canonicalAccountId: canonical.canonicalAccountId,
                webId: solid.webId,
                requestedHandle: input.atproto?.requestedHandle || input.username,
                activityPubActorId: activitypub?.actorId || solid.webId,
                activityPubHandle: activitypub?.handle || null,
                didMethod: atprotoDidMethod,
                profile: input.profile,
                force: input.atproto?.force ?? false
              });
            }

            try {
              assertUnifiedResult({
                webId: solid.webId, actorId: activitypub?.actorId,
                did: atproto?.did, repoInitialized: atproto?.repoInitialized
              });
            } catch (error) {
              throw new MoleculerError((error as ErrorLike).message, 503, (error as ErrorLike).code as string);
            }

            await ctx.call('account-provisioning-state.markPhase', {
              provisioningId,
              phase: currentPhase,
              status: 'completed'
            });
          }

          await ctx.call('account-provisioning-state.finalize', {
            provisioningId,
            state: 'completed'
          });

          return {
            canonicalAccountId: canonical.canonicalAccountId,
            webId: solid.webId,
            activitypub: activitypub
              ? {
                  actorId: activitypub.actorId,
                  handle: activitypub.handle,
                  inbox: activitypub.inbox,
                  outbox: activitypub.outbox
                }
              : null,
            atproto: atproto
              ? {
                  did: atproto.did,
                  handle: atproto.handle,
                  repoInitialized: !!atproto.repoInitialized,
                  atprotoPdsUrl: atproto.atprotoPdsUrl || null
                }
              : null,
            solid: {
              webId: solid.webId,
              podBaseUrl: solid.podBaseUrl
            },
            provisioning: {
              state: 'completed',
              warnings: warnings.length > 0 ? warnings : undefined
            },
            createdAt: canonical.createdAt || new Date().toISOString()
          };
        } catch (e) {
          failedPhases.push(currentPhase);

          try {
            await ctx.call('account-provisioning-state.markPhase', {
              provisioningId,
              phase: currentPhase,
              status: signupStarted ? 'reconciliation_required' : 'failed',
              detail: (e as ErrorLike).type || 'UNIFIED_ACCOUNT_PROVISIONING_FAILED'
            });

            await ctx.call('account-provisioning-state.finalize', {
              provisioningId,
              state: signupStarted ? 'reconciliation_required' : 'failed'
            });
          } catch (stateErr) {
            this.logger.warn(
              `Failed to update provisioning state after error in phase "${currentPhase}": ${(stateErr as ErrorLike).message}`
            );
          }

          const statusCode = Number.isFinite(Number((e as ErrorLike).code)) ? Number((e as ErrorLike).code) : 500;

          throw new MoleculerError(
            signupStarted
              ? 'Unified account outcome requires authoritative reconciliation'
              : 'Unified account provisioning failed before account creation',
            signupStarted ? 503 : statusCode,
            signupStarted ? 'ACCOUNT_PROVISIONING_UNCERTAIN' : ((e as ErrorLike).type || 'UNIFIED_ACCOUNT_PROVISIONING_FAILED'),
            { phase: currentPhase, retryable: false }
          );
        }
      }
    }
  },

  methods: {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- every protocol is mandatory, whatever the input
    requestedProtocolsFromInput(input: unknown) {
      return {
        solid: true,
        activitypub: true,
        atproto: true
      };
    }
  }
};

// Moleculer's service loader reads the default export.
export default UnifiedAccountService;
