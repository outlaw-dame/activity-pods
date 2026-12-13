import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

/** The parameters of activitypub-provisioning.provisionForAccount. */
interface ProvisionParams {
  canonicalAccountId: string;
  webId: string;
  username: string;
  profile?: object;
}
/** An account, as auth.account.findByWebId answers it. */
interface Account {
  username?: unknown;
}
/** An ActivityPub actor, as activitypub.actor.awaitCreateComplete answers it. */
interface Actor {
  id?: string;
  inbox?: string;
  outbox?: string;
  followers?: string;
  following?: string;
  preferredUsername?: string;
}
/** The parts of a Moleculer Context the action reads. */
interface ProvisioningContext {
  params: ProvisionParams;
  call: <T = unknown>(
    action: string,
    params: Record<string, unknown>,
    opts?: { meta: Record<string, unknown> }
  ) => Promise<T>;
}

/**
 * How long signup waits for a new actor's inbox, outbox, followers and following to be attached. SemApps attaches
 * them one after another from an event handler, while the Pod's containers are being created at the same time, so on
 * a busy or freshly started server it can take longer than SemApps' own 20-second default: testr2's staging signup
 * on 2026-12-13 timed out at 20 s, and its followers and following were attached 7 s later. Waiting longer is safe:
 * the wait only reads, and it returns as soon as the actor is complete.
 * ACTIVITYPUB_ACTOR_READY_TIMEOUT_MS (default 90000, at least 20000) and ACTIVITYPUB_ACTOR_READY_POLL_MS
 * (default 1000, 250 to 5000) tune it.
 */
export function actorReadyWait(env: Record<string, string | undefined> = process.env) {
  const number = (value: string | undefined, fallback: number) => {
    const parsed = Number(value);
    return value !== undefined && value !== '' && Number.isFinite(parsed) ? parsed : fallback;
  };
  const delayMs = Math.min(5_000, Math.max(250, Math.round(number(env.ACTIVITYPUB_ACTOR_READY_POLL_MS, 1_000))));
  const timeoutMs = Math.min(600_000, Math.max(20_000, Math.round(number(env.ACTIVITYPUB_ACTOR_READY_TIMEOUT_MS, 90_000))));
  return { delayMs, maxTries: Math.ceil(timeoutMs / delayMs) };
}

export const ActivityPubProvisioningService = {
  name: 'activitypub-provisioning',
  dependencies: ['activitypub', 'auth.account'],
  actions: {
    provisionForAccount: {
      params: {
        canonicalAccountId: 'string|min:1',
        webId: 'string|min:1',
        username: 'string|min:1',
        profile: { type: 'object', optional: true }
      },
      async handler(ctx: ProvisioningContext) {
        const { canonicalAccountId, webId, username } = ctx.params;

        if (canonicalAccountId !== webId) {
          throw new MoleculerError(
            'Current provisioning path requires canonicalAccountId to equal webId',
            400,
            'CANONICAL_ACCOUNT_ID_WEBID_MISMATCH'
          );
        }

        // In SemApps pod-provider mode, activitypub.actor.get treats an actor as
        // remote whenever ctx.meta.dataset is absent. That is unsafe as a
        // provisioning barrier in a horizontal Pod cell: the actor is local and
        // its authoritative dataset belongs to the local account. Resolve that
        // binding from auth.account rather than trusting caller-supplied routing
        // metadata, then make the local dataset explicit for the whole wait.
        const account = await ctx.call<Account | null | undefined>('auth.account.findByWebId', { webId });
        const dataset = account?.username;
        if (typeof dataset !== 'string' || dataset.length === 0) {
          throw new MoleculerError(
            `Unable to resolve the local dataset for ActivityPub actor ${webId}`,
            500,
            'ACTIVITYPUB_PROVISIONING_DATASET_UNAVAILABLE'
          );
        }
        if (dataset !== username) {
          throw new MoleculerError(
            `ActivityPub provisioning account/dataset mismatch for ${webId}`,
            409,
            'ACTIVITYPUB_PROVISIONING_DATASET_MISMATCH'
          );
        }

        const actor = await ctx.call<Actor | null | undefined>(
          'activitypub.actor.awaitCreateComplete',
          {
            actorUri: webId,
            additionalKeys: ['preferredUsername', 'inbox', 'outbox', 'followers', 'following'],
            ...actorReadyWait()
          },
          { meta: { dataset } }
        );

        if (!actor?.id || !actor?.inbox || !actor?.outbox) {
          throw new MoleculerError('ActivityPub actor provisioning is incomplete', 500, 'ACTIVITYPUB_PROVISIONING_FAILED');
        }

        const preferredUsername = actor.preferredUsername || username;
        const hostname = new URL(actor.id).hostname;

        return {
          actorId: actor.id,
          handle: `@${preferredUsername}@${hostname}`,
          inbox: actor.inbox,
          outbox: actor.outbox,
          followers: actor.followers || null,
          following: actor.following || null
        };
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default ActivityPubProvisioningService;
