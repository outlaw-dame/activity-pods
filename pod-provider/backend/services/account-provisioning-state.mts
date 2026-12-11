import crypto from 'crypto';
import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

/** The state of one phase of an account's provisioning. */
interface PhaseState {
  phase: string;
  status: string;
  detail: string | null;
  updatedAt: string;
}
/** The provisioning state of one account, as get answers it. */
interface ProvisioningState {
  provisioningId: string;
  username: string;
  state: string;
  createdAt: string;
  updatedAt: string;
  phases: Record<string, PhaseState>;
}
/** The parameters of the actions. */
interface ProvisioningStateParams {
  username: string;
  provisioningId: string;
  phase: string;
  status: string;
  detail?: string;
  state: string;
}
/** The parts of a Moleculer Context the actions read. */
interface ProvisioningStateContext {
  params: ProvisioningStateParams;
}
/** The parts of the service the actions and created() use. */
interface ProvisioningStateServiceThis {
  states: Map<string, ProvisioningState>;
}

export const AccountProvisioningStateService = {
  name: 'account-provisioning-state',

  created(this: ProvisioningStateServiceThis) {
    this.states = new Map();
  },

  actions: {
    begin: {
      params: {
        username: 'string|min:1'
      },
      handler(this: ProvisioningStateServiceThis, ctx: ProvisioningStateContext) {
        // Production cannot use a process-local map as a durable account
        // lifecycle. The isolated PostgreSQL candidate must be integrated
        // as a single-writer, crash-safe replacement before promotion.
        if (process.env.NODE_ENV === 'production') {
          throw new MoleculerError(
            'Durable PostgreSQL account provisioning state is required',
            503,
            'ACCOUNT_PROVISIONING_DURABLE_STORE_REQUIRED'
          );
        }
        const provisioningId = `prov-${crypto.randomUUID()}`;
        const now = new Date().toISOString();

        this.states.set(provisioningId, {
          provisioningId,
          username: ctx.params.username,
          state: 'started',
          createdAt: now,
          updatedAt: now,
          phases: {}
        });

        return { provisioningId };
      }
    },

    markPhase: {
      params: {
        provisioningId: 'string|min:1',
        phase: 'string|min:1',
        status: { type: 'enum', values: ['started', 'completed', 'failed', 'reconciliation_required'] },
        detail: { type: 'string', optional: true }
      },
      handler(this: ProvisioningStateServiceThis, ctx: ProvisioningStateContext) {
        const { provisioningId, phase, status, detail } = ctx.params;
        const entry = this.states.get(provisioningId);

        if (!entry) {
          throw new MoleculerError('Provisioning state not found', 404, 'PROVISIONING_NOT_FOUND');
        }

        const now = new Date().toISOString();
        entry.phases[phase] = {
          phase,
          status,
          detail: detail || null,
          updatedAt: now
        };
        entry.updatedAt = now;

        this.states.set(provisioningId, entry);
        return { ok: true };
      }
    },

    finalize: {
      params: {
        provisioningId: 'string|min:1',
        state: { type: 'enum', values: ['completed', 'failed', 'reconciliation_required'] }
      },
      handler(this: ProvisioningStateServiceThis, ctx: ProvisioningStateContext) {
        const { provisioningId, state } = ctx.params;
        const entry = this.states.get(provisioningId);

        if (!entry) {
          throw new MoleculerError('Provisioning state not found', 404, 'PROVISIONING_NOT_FOUND');
        }

        entry.state = state;
        entry.updatedAt = new Date().toISOString();
        this.states.set(provisioningId, entry);

        return { ok: true };
      }
    },

    get: {
      params: {
        provisioningId: 'string|min:1'
      },
      handler(this: ProvisioningStateServiceThis, ctx: ProvisioningStateContext) {
        return this.states.get(ctx.params.provisioningId) || null;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default AccountProvisioningStateService;
