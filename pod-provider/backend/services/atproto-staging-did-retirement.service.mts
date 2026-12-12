/**
 * The operator's retirement of hosted-staging did:plc identities before a staging wipe
 * (lib/atproto-staging-did-retirement.mts). Not published: no HTTP route aliases this service, and its action
 * refuses any call that is not a top-level operator call (scripts/staging/retire-staging-dids.mjs) or that runs
 * anywhere but on the verified hosted-staging provider. Dry run unless confirm is true.
 */
import moleculer from 'moleculer';
import { resolvePlcDirectory } from '../utils/atproto-plc-directory-policy.mts';
import {
  STAGING_DID_RETIREMENT_SERVICE,
  assertOperatorCall,
  assertStagingDidRetirementReleased,
  retireStagingDids
} from '../lib/atproto-staging-did-retirement.mts';
import type { OperatorCallContext } from '../lib/atproto-staging-did-retirement.mts';

const { MoleculerError } = moleculer.Errors;

/** The parts of a Moleculer Context the action uses. */
interface RetirementContext extends OperatorCallContext {
  params: { confirm?: boolean };
  call: (action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the action uses. */
interface RetirementServiceThis {
  settings: { internalBearerToken: string; httpTimeoutMs: number };
  logger: { info: (message: string) => void; warn: (message: string) => void };
}

export const AtprotoStagingDidRetirementService = {
  name: STAGING_DID_RETIREMENT_SERVICE,

  settings: {
    internalBearerToken: process.env.ACTIVITYPODS_TOKEN || '',
    httpTimeoutMs: Number(process.env.APODS_ATPROTO_PLC_HTTP_TIMEOUT_MS) || 10000
  },

  actions: {
    run: {
      // Callable over the transporter by the operator's script; never published to the API gateway.
      visibility: 'public',
      timeout: 0,
      params: {
        confirm: { type: 'boolean', optional: true }
      },
      async handler(this: RetirementServiceThis, ctx: RetirementContext) {
        assertOperatorCall(ctx);
        assertStagingDidRetirementReleased();
        if (!this.settings.internalBearerToken) {
          throw new MoleculerError('The internal signing token is not configured', 503, 'KEY_UNAVAILABLE');
        }
        const confirm = ctx.params?.confirm === true;
        const directory = resolvePlcDirectory();
        this.logger.info(
          `[atproto-staging-did-retirement] ${confirm ? 'retiring' : 'dry run, listing'} hosted DIDs at ${directory}`
        );
        const report = await retireStagingDids({
          call: (action, params, opts) => ctx.call(action, params, opts),
          confirm,
          directory,
          timeoutMs: this.settings.httpTimeoutMs,
          signingMeta: { meta: { $headers: { authorization: `Bearer ${this.settings.internalBearerToken}` } } }
        });
        this.logger.info(
          `[atproto-staging-did-retirement] retirable=${report.retirable.length} retired=${report.retired.length} ` +
            `pending=${report.pending.length} alreadyRetired=${report.alreadyRetired.length} ` +
            `skipped=${report.skipped.length} failed=${report.failed.length}`
        );
        return report;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default AtprotoStagingDidRetirementService;
