import { createRequire } from 'node:module';
import crypto from 'crypto';
import moleculer from 'moleculer';
import paperReleaseMode from '../utils/paper-release-mode.mts';
import { assertUnifiedRequest } from '../utils/unified-identity-policy.mts';
import {coordinatedDisposableSignup}
  from './utils/atproto-account-coordinated-signup.mts';
import type { SignupContext } from './utils/atproto-account-coordinated-signup.mts';

const { isHostedStaging } = paperReleaseMode;
const { Errors } = moleculer;
const { MoleculerError } = Errors;

// The local browser runtime (a disposable candidate) is still CommonJS, and is loaded only when it is configured.
const require = createRequire(import.meta.url);

/** An error as Moleculer, the identity policy or a called action throws it. */
interface ErrorLike {
  message: string;
  code?: unknown;
  type?: string;
  data?: { phase?: unknown; capabilityId?: unknown; reasonCode?: unknown; retryable?: unknown };
}
/** The parameters of unified-account-api.create, as the HTTP route passes them. */
type CreateParams = Record<string, unknown> & {
  appClientId?: unknown;
  redirectUri?: unknown;
  idempotencyKey?: unknown;
  verification?: unknown;
  protocols?: unknown;
};
/** Requested protocols, as the account parameters give them. */
interface ProtocolsInput {
  solid?: unknown;
  activitypub?: unknown;
  atproto?: unknown;
}
/** ATProto settings, as a request or its protocol overlay gives them. */
interface AtprotoInput {
  enabled?: unknown;
  handle?: unknown;
  requestedHandle?: unknown;
  didMethod?: unknown;
  force?: unknown;
}
/** Normalized account parameters, as unified-account.create receives them. */
type AccountParams = Record<string, unknown> & {
  solid?: { enabled?: unknown } & Record<string, unknown>;
  activitypub?: { enabled?: unknown } & Record<string, unknown>;
  atproto?: AtprotoInput & Record<string, unknown>;
  username?: unknown;
  email?: unknown;
};
/** The protocols a signup asks for. */
interface RequestedProtocols {
  solid: boolean;
  activitypub: boolean;
  atproto: boolean;
}
/** A provisioning grant, as provider-capabilities.reserveAccountProvisioning answers it. */
interface ProvisioningGrant {
  idempotencyKey?: unknown;
  idempotency?: { replay?: boolean; statusCode?: number; response?: unknown };
}
/** The parts of a Moleculer Context the action uses. */
interface CreateContext {
  params: CreateParams | null;
  meta: {
    $headers?: Record<string, string | undefined>;
    $statusCode?: number;
    $responseHeaders?: Record<string, unknown>;
  };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
  broker: {
    call: (action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<unknown>;
  };
}
/** The local browser runtime of candidates/local-browser-provider-runtime.js. */
interface LocalBrowserRuntime {
  start: () => Promise<void>;
  close: () => Promise<void>;
}
/** The parts of the service the lifecycle handlers, the action and the methods use. */
interface UnifiedAccountApiThis {
  localBrowserRuntime?: LocalBrowserRuntime;
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void; error: (message: string) => void };
  beginDisposableEnrollment?: NonNullable<Parameters<typeof coordinatedDisposableSignup>[0]>['beginEnrollment'];
  localBrowserSignupTransaction?: NonNullable<Parameters<typeof coordinatedDisposableSignup>[0]>['browserTransaction'];
  normalizeAccountCreateParams: (params: CreateParams) => AccountParams;
  normalizeDidMethod: (value: unknown) => unknown;
  requestedProtocolsFromAccountParams: (params: AccountParams) => RequestedProtocols;
  fingerprintAccountCreateRequest: (input: {
    appClientId: unknown;
    redirectUri: unknown;
    accountParams: AccountParams;
    requestedProtocols: RequestedProtocols;
  }) => string;
  stableStringify: (value: unknown) => string;
}

export const UnifiedAccountApiService = {
  name: 'unified-account-api',
  dependencies: ['api', 'provider-capabilities', 'unified-account'],

  created(this: UnifiedAccountApiThis) {
    if (process.env.PAPER_LOCAL_BROWSER_CONFIG !== undefined) {
      this.localBrowserRuntime = (require('../candidates/local-browser-provider-runtime') as {
        createLocalBrowserRuntime: (service: UnifiedAccountApiThis, config: string) => LocalBrowserRuntime;
      })
        .createLocalBrowserRuntime(this, process.env.PAPER_LOCAL_BROWSER_CONFIG);
    }
  },
  async stopped(this: UnifiedAccountApiThis) {
    await this.localBrowserRuntime?.close();
  },
  async started(this: UnifiedAccountApiThis) {
    await this.localBrowserRuntime?.start();
    await this.broker.call('api.addRoute', {
      route: {
        path: '/',
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false } },
        onBeforeCall(ctx: CreateContext, route: unknown, req: { headers: Record<string, string | undefined> }) {
          ctx.meta.$headers = req.headers;
        },
        aliases: {
          'POST /api/accounts/create': 'unified-account-api.create'
        }
      },
      toBottom: false
    });

    this.logger.info('[UnifiedAccount] Route POST /api/accounts/create registered');
  },

  actions: {
    async create(this: UnifiedAccountApiThis, ctx: CreateContext) {
      // This entry point requires an *actual* verified signed PDS repo,
      // durable PostgreSQL account ledger, and enforceable SAI authority.
      // The current candidates are deliberately nonactivated. Do not
      // allow a config toggle to turn fixture booleans into live accounts.
      if (process.env.NODE_ENV === 'production' && !isHostedStaging()) {
        throw new MoleculerError(
          'Unified account release gate is closed until canonical PDS, PostgreSQL and SAI verification',
          503,
          'UNIFIED_ACCOUNT_RELEASE_GATE_CLOSED',
          { retryable: false }
        );
      }
      // Never let an HTTP caller supply a previously issued claim or an
      // apparent grant; those belong exclusively to the trusted coordinator.
      const rawParams=ctx.params||{};
      if (Object.keys(rawParams).some(key=>[
        'datasetAdminTicket','accountCoordinatorTicket','accountCoordinatorAdmission','accountCoordinatorProof',
        'accountProvisioning','reservationId','fenceToken','dailyLimit',
        'requestFingerprint','issuer','signedTicket'
      ].includes(key))) {
        throw new MoleculerError('Client-supplied account coordinator authority is forbidden',
          400,'ACCOUNT_COORDINATOR_INPUT_DENIED',{retryable:false});
      }
      if (process.env.APODS_ACCOUNT_COORDINATOR_DISPOSABLE === 'confirmed' || isHostedStaging()) {
        return coordinatedDisposableSignup({ctx:ctx as SignupContext,api:this,beginEnrollment:this.beginDisposableEnrollment,browserTransaction:this.localBrowserSignupTransaction});
      }
      let provisioningGrant: ProvisioningGrant | null = null;
      let accountCreationStarted = false;

      try {
        const accountParams = this.normalizeAccountCreateParams(ctx.params || {});
        const headers = ctx.meta?.$headers || {};
        const appClientId = ctx.params?.appClientId;
        const idempotencyKey = headers['idempotency-key'] || headers['Idempotency-Key'] || ctx.params?.idempotencyKey;
        const requestedProtocols = this.requestedProtocolsFromAccountParams(accountParams);

        provisioningGrant = await ctx.call('provider-capabilities.reserveAccountProvisioning', {
          appClientId,
          authorization: headers.authorization || headers.Authorization || '',
          origin: headers.origin || headers.Origin || '',
          redirectUri: ctx.params?.redirectUri,
          idempotencyKey,
          requestFingerprint: this.fingerprintAccountCreateRequest({
            appClientId,
            redirectUri: ctx.params?.redirectUri,
            accountParams,
            requestedProtocols
          }),
          username: accountParams.username,
          email: accountParams.email,
          requestedProtocols,
          verification: ctx.params?.verification
        }) as ProvisioningGrant;

        if (provisioningGrant.idempotency?.replay === true) {
          ctx.meta.$statusCode = provisioningGrant.idempotency.statusCode || 201;
          return provisioningGrant.idempotency.response;
        }

        // The RPC can commit a WebID or PLC side effect and then time out.
        // From this point forward, no catch handler may mark the reservation
        // definitively failed or release it for a second identity creation.
        accountCreationStarted = true;
        // Do not forward HTTP headers, browser identity or arbitrary request
        // metadata into the privileged account-creation RPC. Pass only the
        // verified provider grant through a fresh broker call.
        const result = await ctx.broker.call('unified-account.create', accountParams, {
          meta: { accountProvisioning: provisioningGrant }
        });

        // An account may already be provisioned when this acknowledgment is
        // lost. Do not return 201 or release its idempotency reservation as
        // "failed": either action could cause a second DID on retry.
        try {
          const committed = await ctx.call('provider-capabilities.completeAccountProvisioning', {
            grant: provisioningGrant,
            response: result,
            statusCode: ctx.meta.$statusCode || 201
          }) as { ok?: unknown; stored?: unknown } | null;
          // A lost/expired reservation must never be interpreted as
          // successful durable completion. For opt-in idempotency, the
          // completed record must be visible to the authoritative store.
          if (provisioningGrant.idempotencyKey &&
              (committed?.ok !== true || committed.stored !== true)) {
            throw new Error('Account completion reservation was not persisted');
          }
        } catch (stateErr) {
          this.logger.error('[UnifiedAccount] Durable completion acknowledgement was not confirmed');
          throw new MoleculerError(
            'Account state requires reconciliation before a retry',
            503,
            'ACCOUNT_COMPLETION_UNCERTAIN',
            { retryable: false }
          );
        }

        ctx.meta.$statusCode = 201;
        return result;
      } catch (error) {
        const e = error as ErrorLike;
        if (accountCreationStarted) {
          // The underlying lifecycle may have succeeded before failing at
          // the transport layer. Keep the reservation in-progress until the
          // authoritative store reconciles WebID, AP, PLC and PDS.
          const uncertainType = e.type === 'ACCOUNT_COMPLETION_UNCERTAIN'
            ? e.type : 'ACCOUNT_PROVISIONING_UNCERTAIN';
          throw new MoleculerError(
            'Account provisioning outcome needs reconciliation before a retry',
            503,
            uncertainType,
            { retryable: false }
          );
        }
        if (provisioningGrant && provisioningGrant.idempotency?.replay !== true) {
          try {
            await ctx.call('provider-capabilities.failAccountProvisioning', {
              grant: provisioningGrant,
              reasonCode: e.type || 'provisioning_failed',
              message: e.message
            });
          } catch (stateErr) {
            this.logger.warn(`[UnifiedAccount] Failed to mark provisioning idempotency failure: ${(stateErr as ErrorLike).message}`);
          }
        }

        const statusCode = Number.isFinite(Number(e.code)) ? Number(e.code) : 500;
        throw new MoleculerError(
          e.message || 'Unable to create account',
          statusCode,
          e.type || 'UNIFIED_ACCOUNT_CREATE_FAILED',
          {
            phase: e.data?.phase,
            capabilityId: e.data?.capabilityId,
            reasonCode: e.data?.reasonCode,
            retryable: e.data?.retryable
          }
        );
      }
    }
  },

  methods: {
    normalizeAccountCreateParams(this: UnifiedAccountApiThis, params: CreateParams): AccountParams {
      const accountParams: AccountParams = { ...params };
      const protocols = (params.protocols && typeof params.protocols === 'object' ? params.protocols : null) as ProtocolsInput | null;
      const requested = {
        ...accountParams,
        ...(protocols ? {
          solid: protocols.solid ?? accountParams.solid,
          activitypub: protocols.activitypub ?? accountParams.activitypub,
          atproto: protocols.atproto ?? accountParams.atproto
        } : {})
      };
      try {
        // The protocol overlay can shadow an existing identity or migration
        // claim in the original request. Reject the raw input before grant
        // reservation or idempotency state, then validate the normalized
        // effective protocol selection as well.
        assertUnifiedRequest(params);
        assertUnifiedRequest(requested);
      } catch (error) {
        throw new MoleculerError((error as ErrorLike).message, 400, (error as ErrorLike).code as string);
      }

      if (protocols) {
        if (Object.prototype.hasOwnProperty.call(protocols, 'solid')) {
          accountParams.solid = {
            ...(accountParams.solid || {}),
            enabled: protocols.solid !== false
          };
        }

        if (Object.prototype.hasOwnProperty.call(protocols, 'activitypub')) {
          accountParams.activitypub = {
            ...(accountParams.activitypub || {}),
            enabled: protocols.activitypub !== false
          };
        }

        if (Object.prototype.hasOwnProperty.call(protocols, 'atproto')) {
          const atproto = protocols.atproto;
          const atprotoConfig = (atproto && typeof atproto === 'object' ? atproto : { enabled: atproto === true }) as AtprotoInput;
          accountParams.atproto = {
            ...(accountParams.atproto || {}),
            enabled: atprotoConfig.enabled !== false,
            requestedHandle:
              atprotoConfig.handle || atprotoConfig.requestedHandle || accountParams.atproto?.requestedHandle,
            didMethod: this.normalizeDidMethod(atprotoConfig.didMethod || accountParams.atproto?.didMethod),
            force: atprotoConfig.force ?? accountParams.atproto?.force
          };
        }
      }

      if (accountParams.atproto?.didMethod) {
        accountParams.atproto = {
          ...accountParams.atproto,
          didMethod: this.normalizeDidMethod(accountParams.atproto.didMethod)
        };
      }

      delete accountParams.appClientId;
      delete accountParams.verification;
      delete accountParams.protocols;
      delete accountParams.acceptedTermsVersion;
      delete accountParams.redirectUri;
      delete accountParams.idempotencyKey;

      return accountParams;
    },

    normalizeDidMethod(value: unknown) {
      return value === 'did:plc' ? 'plc' : value;
    },

    requestedProtocolsFromAccountParams(params: AccountParams): RequestedProtocols {
      return {
        solid: params.solid?.enabled !== false,
        activitypub: params.activitypub?.enabled !== false,
        atproto: params.atproto?.enabled !== false
      };
    },

    fingerprintAccountCreateRequest(this: UnifiedAccountApiThis, input: {
      appClientId: unknown;
      redirectUri: unknown;
      accountParams: AccountParams;
      requestedProtocols: RequestedProtocols;
    }) {
      return crypto
        .createHash('sha256')
        .update(
          this.stableStringify({
            appClientId: input.appClientId || null,
            redirectUri: input.redirectUri || null,
            account: input.accountParams,
            requestedProtocols: input.requestedProtocols
          })
        )
        .digest('hex');
    },

    stableStringify(this: UnifiedAccountApiThis, value: unknown): string {
      if (Array.isArray(value)) {
        return `[${value.map(item => this.stableStringify(item)).join(',')}]`;
      }

      if (value && typeof value === 'object') {
        return `{${Object.keys(value)
          .sort()
          .map(key => `${JSON.stringify(key)}:${this.stableStringify((value as Record<string, unknown>)[key])}`)
          .join(',')}}`;
      }

      return JSON.stringify(value);
    }
  }
};

export default UnifiedAccountApiService;
