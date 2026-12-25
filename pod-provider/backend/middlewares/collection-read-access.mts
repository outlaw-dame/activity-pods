import { arrayOf, getDatasetFromUri } from '@semapps/ldp';
import moleculer from 'moleculer';
import { isLocalUri } from './lazy-post-collections.mts';

/**
 * Checks the reader's WebACL read right before a collection on this provider is served.
 *
 * SemApps' WebAclMiddleware checks `ldp.resource.get`, but leaves `activitypub.collection.get` to the
 * triplestore, which applies no WebACL to Pod datasets (see ../../docs/pod-sparql-access-control.md).
 * This applies the same rules as `ldp.resource.get` to a whole collection, to each page of it, and to its
 * FEP-5bf0 views (`<collection>/streams/<view>`), which are served without going through `collection.get`:
 *
 * - `system` and the Pod owner may read it;
 * - anyone else, applications included, needs the read right, on the collection or through its container;
 * - or a capability for the collection, issued by someone who controls it.
 *
 * The check comes before the collection is looked up, so a refused reader can't use a page cursor to find out
 * whether something is in it. Items are still checked one by one afterwards, as before.
 *
 * It must be listed before AppControlMiddleware (so run inside it), which reads the inbox and outbox as
 * `system` for applications granted apods:ReadInbox or apods:ReadOutbox.
 */

type JsonRecord = Record<string, unknown>;
interface CollectionReadContext {
  params: { resourceUri?: unknown; webId?: string };
  meta: JsonRecord & {
    webId?: string;
    dataset?: unknown;
    authorization?: { capabilityPresentation?: { verifiableCredential?: unknown } };
  };
  call: (action: string, params: JsonRecord, opts?: { meta: JsonRecord }) => Promise<unknown>;
}
type ActionHandler = (ctx: CollectionReadContext) => unknown;
interface Rights {
  read?: boolean;
  control?: boolean;
}

const { MoleculerError } = moleculer.Errors;
const VIEW_MARKER = '/streams/';

/** The collection each guarded action reads. */
const COLLECTION_OF: Record<string, (resourceUri: string) => string> = {
  'activitypub.collection.get': uri => uri,
  'fep-5bf0-collection-views.getView': uri => uri.split(VIEW_MARKER, 1).join('')
};

/** hasRights, looked up in the collection's own Pod: the caller's meta may name another one. */
async function hasRight(ctx: CollectionReadContext, resourceUri: string, webId: string, right: keyof Rights) {
  const hadDataset = 'dataset' in ctx.meta;
  const callerDataset = ctx.meta.dataset;
  try {
    const rights = (await ctx.call(
      'webacl.resource.hasRights',
      { resourceUri, rights: { [right]: true }, webId },
      { meta: { dataset: getDatasetFromUri(resourceUri) } }
    )) as Rights | null;
    return rights?.[right] === true;
  } finally {
    // Moleculer merges a nested call's meta back into the caller's.
    if (hadDataset) ctx.meta.dataset = callerDataset;
    else delete ctx.meta.dataset;
  }
}

/** Whether the request carries a capability to read the collection, as WebAclMiddleware decides it for a resource. */
async function hasReadCapability(ctx: CollectionReadContext, collectionUri: string) {
  const presentation = ctx.meta.authorization?.capabilityPresentation;
  if (!presentation) return false;
  const credentials = arrayOf(presentation.verifiableCredential) as JsonRecord[];
  if (credentials.length === 0) return false;
  const idOf = (value: unknown) => (value as JsonRecord | null)?.id ?? value;
  const allGrantRead = credentials.every(credential => {
    const authorization = (credential?.credentialSubject as JsonRecord | undefined)?.['apods:hasAuthorization'] as
      | JsonRecord
      | undefined;
    return (
      !!authorization &&
      arrayOf(authorization.type).includes('acl:Authorization') &&
      arrayOf(authorization['acl:mode']).includes('acl:Read') &&
      arrayOf(idOf(authorization['acl:accessTo'])).includes(collectionUri)
    );
  });
  const issuer = idOf(credentials[0]?.issuer);
  return allGrantRead && typeof issuer === 'string' && hasRight(ctx, collectionUri, issuer, 'control');
}

export const CollectionReadAccessMiddleware = ({ baseUrl }: { baseUrl: string }) => ({
  name: 'CollectionReadAccessMiddleware',
  async started() {
    if (!baseUrl) throw new Error('The baseUrl config is missing for the CollectionReadAccessMiddleware');
  },
  localAction(next: ActionHandler, action: { name: string }): ActionHandler {
    const collectionOf = COLLECTION_OF[action.name];
    if (!collectionOf) return next;

    return async ctx => {
      const webId = ctx.params.webId || ctx.meta.webId || 'anon';
      if (webId === 'system' || typeof ctx.params.resourceUri !== 'string') return next(ctx);

      const collectionUri = collectionOf(ctx.params.resourceUri);
      // WebACL only covers what this provider hosts.
      if (!isLocalUri(collectionUri, baseUrl)) return next(ctx);

      // The Pod owner. With the slash, or "bob" would own the Pod of "bobby".
      if (collectionUri.startsWith(`${webId}/`)) return next(ctx);

      // Throws 404 if there is no such collection, as reading it would.
      if (await hasRight(ctx, collectionUri, webId, 'read')) return next(ctx);
      if (await hasReadCapability(ctx, collectionUri)) return next(ctx);

      throw new MoleculerError('Forbidden', 403, 'ACCESS_DENIED');
    };
  }
});
