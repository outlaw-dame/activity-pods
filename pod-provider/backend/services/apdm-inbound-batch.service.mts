// APDM inbound batch: deliver one verified remote activity to several local inboxes in one call.
//
// Local actors advertise no sharedInbox, so a remote server sends the same activity once per local
// recipient inbox, and the sidecar used to hand each copy to activitypub.inbox.post on its own: every
// copy repeated the account lookup and ran its own side-effects job. deliver() takes all the inboxes a
// copy of one activity was delivered to (the sidecar groups copies that arrive together) and does, per
// call:
//   - the inbox checks of inbox.post for each inbox (resource exists, owner, collection exists),
//   - ONE account lookup for every owner (apdm.local-write.findAccountsByWebIds, falling back to
//     auth.account.findByWebId for any it does not resolve), with the same 404 / 410 outcomes,
//   - ONE activitypub.side-effects.processInbox job for every recipient (bounded concurrency inside the
//     job, each recipient's processors in registration order, as for a local post),
//   - and still ONE WRITE PER RECIPIENT POD: a Create's object and activity together through the
//     merged-delivery registry, otherwise apdm.local-write.storeAndLink, otherwise the upstream
//     ldp.remote.store, activity.attach and collection.add.
// Then it emits activitypub.inbox.received per recipient, as inbox.post does.
//
// The result is per inbox, so the caller can acknowledge, retry or drop each delivery on its own:
// { results: [{ targetInbox, status: 202 | 404 | 410 | 500, error? }] }.
//
// Kill switch: APDM_INBOUND_BATCH=false makes deliver() call activitypub.inbox.post once per inbox
// (the upstream path), still answering per inbox.
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { activityFingerprint } from '../utils/apdm-activity-fingerprint.mts';

/** An ActivityPub activity, as the action reads it. */
type Activity = Record<string, unknown> & { id?: unknown; actor?: unknown };
/** An account, as the account lookups return it. */
interface Account {
  username: string;
  deletedAt?: unknown;
}
/** A delivery's result, per inbox. */
interface InboxResult {
  targetInbox: string;
  status: number;
  error?: string | null;
}
/** An error, or whatever a failed call threw. */
type ErrorLike = { code?: unknown; status?: unknown; message?: string } | null | undefined;
/** An entry of the merged-delivery registry. */
interface MergedDeliveryEntry {
  resource: Record<string, unknown>;
  fingerprint: string;
  recipients: Set<string>;
  delivered: Set<string>;
  apdmInboundRefs: number;
}
/** The parts of a Moleculer Context the action uses. */
interface DeliverContext {
  params: { collectionUris: string[]; activity: Activity };
  meta: { webId?: string; skipSignatureValidation?: boolean };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
  emit: (event: string, payload: Record<string, unknown>, opts?: Record<string, unknown>) => unknown;
}
/** The parts of the service the action uses. */
interface ApdmInboundBatchServiceThis {
  settings: { podProvider: boolean };
  logger: { warn: (message: string) => void; error: (message: string) => void };
}

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);
// The merged-delivery registry is shared, under a global symbol, with the synchronizer that stores Creates.
const registryHolder = globalThis as unknown as Record<symbol, Map<unknown, MergedDeliveryEntry> | undefined>;

const ENV = 'APDM_INBOUND_BATCH';
const REGISTRY_KEY = Symbol.for('semapps-atproto.apdm.merged-local-delivery');
const MAX_INBOXES = 2000;
const DEFAULT_CONCURRENCY = 8;

function isEnabled(env: NodeJS.ProcessEnv = process.env) {
  return env[ENV] !== 'false';
}

function concurrency(env: NodeJS.ProcessEnv = process.env) {
  const raw = env.APDM_INBOUND_BATCH_CONCURRENCY;
  return /^[1-9]\d*$/u.test(raw || '') ? Math.min(Number(raw), 32) : DEFAULT_CONCURRENCY;
}

async function boundedMap<T, R>(items: T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const index = next++;
        results[index] = await fn(items[index] as T, index);
      }
    })
  );
  return results;
}

function objectIdToCurrent(activity: Activity): Record<string, unknown> | undefined {
  // Same as @semapps/activitypub utils.objectIdToCurrent: keep the activity, with its object id as-is.
  // eslint-disable-next-line global-require
  return require('@semapps/activitypub/dist/utils.js').objectIdToCurrent(activity);
}

// Moleculer merges a callee's ctx.meta back into the caller's, and SemApps' ldp.resource hook sets
// ctx.meta.dataset from the resource URI when none is set. Without an explicit dataset, the first inbox's
// dataset would leak into every later call of this batch, so each call states its own (undefined lets the
// callee resolve it from the URI, as for a lone inbox.post).
function isolated(meta: Record<string, unknown>) {
  return { meta: { dataset: undefined, ...meta } };
}

function statusOf(error: ErrorLike) {
  const code = Number(error && (error.code || error.status));
  return code >= 400 && code < 600 ? code : 500;
}

export const ApdmInboundBatchService = {
  name: 'apdm.inbound-batch',
  settings: {
    podProvider: true
  },
  actions: {
    deliver: {
      visibility: 'public',
      params: {
        collectionUris: { type: 'array', items: 'string', min: 1, max: MAX_INBOXES },
        activity: 'object'
      },
      async handler(this: ApdmInboundBatchServiceThis, ctx: DeliverContext) {
        const { activity } = ctx.params;
        const collectionUris = [...new Set(ctx.params.collectionUris)];
        if (activity.actor !== ctx.meta.webId) {
          throw new MoleculerError('Activity actor is not the same as the posting actor', 401, 'INVALID_ACTOR');
        }
        const meta = { webId: ctx.meta.webId, skipSignatureValidation: ctx.meta.skipSignatureValidation === true };
        const results = new Map<string, InboxResult>(
          collectionUris.map(uri => [uri, { targetInbox: uri, status: 202 }])
        );
        const fail = (uri: string, error: ErrorLike) => {
          results.set(uri, { targetInbox: uri, status: statusOf(error), error: error && error.message });
        };

        if (!isEnabled() || !this.settings.podProvider) {
          await boundedMap(collectionUris, concurrency(), async collectionUri => {
            try {
              await ctx.call('activitypub.inbox.post', { collectionUri, ...activity }, isolated(meta));
            } catch (error) {
              fail(collectionUri, error as ErrorLike);
            }
          });
          return { batched: false, results: [...results.values()] };
        }
        if (!meta.skipSignatureValidation) {
          // Signatures are checked once per HTTP request; a batch only comes from the verifying sidecar.
          throw new MoleculerError('Batched inbound delivery requires a verified actor', 401, 'UNVERIFIED');
        }

        // 1. The inbox checks inbox.post makes before anything else, and each inbox's owner.
        const owners = new Map<string, string>(); // collectionUri -> owner webId
        await boundedMap(collectionUris, concurrency(), async collectionUri => {
          try {
            if (!collectionUri.startsWith('http')) {
              throw new MoleculerError(`The collectionUri ${collectionUri} is not a valid URL`, 400, 'BAD_REQUEST');
            }
            if (
              !(await ctx.call(
                'ldp.resource.exist',
                { resourceUri: collectionUri, webId: 'system' },
                isolated({ webId: 'system' })
              ))
            ) {
              throw new MoleculerError('Not found', 404, 'NOT_FOUND');
            }
            const owner = await ctx.call<string | undefined>(
              'activitypub.collection.getOwner',
              { collectionUri, collectionKey: 'inbox' },
              isolated({ webId: meta.webId }) // as inbox.post: the posting actor
            );
            if (!owner) throw new MoleculerError('Not found', 404, 'NOT_FOUND');
            owners.set(collectionUri, owner);
          } catch (error) {
            fail(collectionUri, error as ErrorLike);
          }
        });

        // 2. One account lookup for every owner.
        const ownerWebIds = [...new Set(owners.values())];
        let accounts: Record<string, Account | undefined> = {};
        try {
          accounts =
            (await ctx.call<Record<string, Account | undefined> | undefined>(
              'apdm.local-write.findAccountsByWebIds',
              { webIds: ownerWebIds },
              isolated({ webId: 'system' })
            )) || {};
        } catch (error) {
          this.logger.warn(
            `Batched account lookup failed, looking accounts up one by one: ${(error as Error).message}`
          );
        }
        await boundedMap(
          ownerWebIds.filter(webId => !accounts[webId]),
          concurrency(),
          async webId => {
            try {
              const account = await ctx.call<Account | undefined>(
                'auth.account.findByWebId',
                { webId },
                isolated({ webId: meta.webId })
              );
              if (account) accounts[webId] = account;
            } catch (error) {
              this.logger.warn(`Account lookup for ${webId} failed: ${(error as Error).message}`);
            }
          }
        );
        const datasets: Record<string, string> = {}; // owner webId -> dataset
        for (const [collectionUri, owner] of owners) {
          const account = accounts[owner];
          if (!account) {
            owners.delete(collectionUri);
            fail(collectionUri, new MoleculerError('Not found', 404, 'NOT_FOUND'));
          } else if (account.deletedAt) {
            owners.delete(collectionUri);
            fail(collectionUri, new MoleculerError('User does not exist anymore', 410, 'GONE'));
          } else {
            datasets[owner] = account.username;
          }
        }

        // 3. The collection check, in each recipient's dataset.
        await boundedMap([...owners.keys()], concurrency(), async collectionUri => {
          const owner = owners.get(collectionUri) as string;
          try {
            const exists = await ctx.call(
              'activitypub.collection.exist',
              { resourceUri: collectionUri, webId: 'system' },
              { meta: { dataset: datasets[owner], webId: 'system' } }
            );
            if (!exists) throw new MoleculerError('Not found', 404, 'NOT_FOUND');
          } catch (error) {
            owners.delete(collectionUri);
            fail(collectionUri, error as ErrorLike);
          }
        });

        const recipients = [...new Set(owners.values())];
        if (recipients.length === 0) return { batched: true, results: [...results.values()] };
        const storable = typeof activity.id === 'string' && !activity.id.includes('#');
        // Same switch as the inbox.post patch: APDM_INBOUND_COMBINED_WRITE=false stores each inbox's copy
        // with the upstream ldp.remote.store, activity.attach and collection.add, batched or not.
        const combinedWrite = process.env.APDM_INBOUND_COMBINED_WRITE !== 'false';

        // 4. Let the synchronizer store a Create's object and the activity in one update per Pod.
        let entry: MergedDeliveryEntry | undefined;
        if (
          storable &&
          combinedWrite &&
          process.env.APDM_MERGE_LOCAL_DELIVERY !== 'false' &&
          process.env.APDM_COMBINED_LOCAL_WRITE !== 'false'
        ) {
          if (!(registryHolder[REGISTRY_KEY] instanceof Map)) registryHolder[REGISTRY_KEY] = new Map();
          const existing = registryHolder[REGISTRY_KEY].get(activity.id);
          const resource = objectIdToCurrent(activity);
          // The id is the sender's choice: only deliveries of this exact body share an entry, and the
          // synchronizer merges only when the activity it processes has the same fingerprint.
          const fingerprint = activityFingerprint(activity);
          if (existing && Number.isInteger(existing.apdmInboundRefs) && existing.fingerprint === fingerprint) {
            entry = existing;
          } else if (!existing && resource && (resource.id || resource['@id']) === activity.id) {
            entry = { resource, fingerprint, recipients: new Set(), delivered: new Set(), apdmInboundRefs: 0 };
            registryHolder[REGISTRY_KEY].set(activity.id, entry);
          }
          if (entry) {
            for (const recipient of recipients) entry.recipients.add(recipient);
            entry.apdmInboundRefs += 1;
          }
        }

        try {
          // 5. One side-effects job for every recipient.
          try {
            await ctx.call(
              'activitypub.side-effects.processInbox',
              { activity, recipients, apdmRecipientDatasets: datasets },
              isolated({ webId: 'system' })
            );
          } catch (error) {
            // inbox.post logs processor failures and carries on; so does the batch.
            this.logger.error((error as Error).message);
          }

          // 6. One write per recipient Pod.
          await boundedMap([...owners.entries()], concurrency(), async ([collectionUri, owner]) => {
            const dataset = datasets[owner];
            const callMeta = { meta: { dataset, webId: 'system' } };
            try {
              if (storable) {
                let stored = Boolean(entry && entry.delivered.has(owner));
                if (!stored && combinedWrite) {
                  try {
                    const resource = objectIdToCurrent(activity);
                    const containerUri =
                      resource && (resource.id || resource['@id']) === activity.id
                        ? await ctx.call<string | undefined>(
                            'activitypub.activity.getContainerUri',
                            { webId: owner },
                            callMeta
                          )
                        : undefined;
                    if (containerUri) {
                      const combined = await ctx.call<{ handled?: unknown } | undefined>(
                        'apdm.local-write.storeAndLink',
                        {
                          resource,
                          webId: owner,
                          dataset,
                          collectionUris: [collectionUri],
                          containerUris: [containerUri]
                        },
                        callMeta
                      );
                      stored = Boolean(combined && combined.handled);
                    }
                  } catch (error) {
                    this.logger.warn(
                      `Combined inbound write for ${activity.id} failed, storing it step by step: ${(error as Error).message}`
                    );
                  }
                }
                if (!stored) {
                  await ctx.call(
                    'ldp.remote.store',
                    { resource: objectIdToCurrent(activity), mirrorGraph: false, keepInSync: false, webId: owner },
                    callMeta
                  );
                  await ctx.call('activitypub.activity.attach', { resourceUri: activity.id, webId: owner }, callMeta);
                  await ctx.call('activitypub.collection.add', { collectionUri, item: activity }, callMeta);
                }
              } else {
                ctx.emit(
                  'activitypub.collection.added',
                  { collectionUri, item: activity },
                  { meta: { webId: null, dataset: null } }
                );
              }
              ctx.emit(
                'activitypub.inbox.received',
                { activity, recipients: [owner], local: false },
                { meta: { webId: null, dataset: null } }
              );
            } catch (error) {
              fail(collectionUri, error as ErrorLike);
            }
          });
        } finally {
          if (entry) {
            entry.apdmInboundRefs -= 1;
            if (entry.apdmInboundRefs <= 0 && registryHolder[REGISTRY_KEY]!.get(activity.id) === entry) {
              registryHolder[REGISTRY_KEY]!.delete(activity.id);
            }
          }
        }
        return { batched: true, results: [...results.values()] };
      }
    }
  }
};

// The schema also carries ENV and MAX_INBOXES, as the CommonJS module.exports did.
Object.assign(ApdmInboundBatchService, { ENV, MAX_INBOXES });

export { ENV, MAX_INBOXES };

// Moleculer's service loader reads the default export.
export default ApdmInboundBatchService;
