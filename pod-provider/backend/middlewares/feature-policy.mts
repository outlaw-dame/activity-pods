/**
 * Presents a Pod's actor document to other ActivityPub servers with its FEP-7aa9 feature policy:
 * `interactionPolicy.canFeature`, with the public under `automaticApproval` (the member's starter-pack-features
 * setting is automatic, the default) or `manualApproval` (they review requests). Mastodon reads a missing
 * canFeature as "no one may feature this account", so without it no curator there would ever ask; GoToSocial and
 * Fedify read the same terms.
 *
 * The policy is not stored on the actor: it follows the setting kept with the member's other preferences, read
 * through `starter-packs.featureApproval` (cached for a minute on each node, dropped when the member changes it).
 * When the setting cannot be read, the document says manualApproval: a curator elsewhere then asks, and the
 * request is answered with the checks and the member's real setting (services/starter-packs.service.mts); nothing
 * is promised that the member did not choose.
 *
 * Only an HTTP read (`ldp.api.get`) that asks for ActivityStreams, of one of this provider's own actors (a WebID
 * <base>/<username> with an inbox), is changed; Solid clients and internal callers keep the stored document.
 * Off switch: POD_STARTER_PACK_FEDERATION=false (with the rest of starter packs over ActivityPub).
 */
import { isFederationEnabled, withFeaturePolicy } from '../lib/starter-packs.mts';
import type { FeaturesApproval } from '../lib/starter-packs.mts';
import { hasActorType } from '../utils/actor-metadata.mts';
import { varyOnAccept, wantsActivityStreams } from './actor-main-key.mts';

type JsonRecord = Record<string, unknown>;
type ActionHandler = (ctx: unknown) => unknown;
interface CallingContext {
  call: (action: string, params: JsonRecord) => Promise<unknown>;
}

const idOf = (value: unknown): string | null => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const id = (value as JsonRecord).id ?? (value as JsonRecord)['@id'];
  return typeof id === 'string' ? id : null;
};

/** The WebID of one of this provider's own accounts (<base>/<username>), or null. */
export function podActorIdOf(doc: unknown, baseUrl: string | undefined): string | null {
  const id = idOf(doc);
  if (!id || !baseUrl || !hasActorType(doc) || !(doc as JsonRecord).inbox) return null;
  try {
    const url = new URL(id);
    const base = new URL(baseUrl);
    if (url.origin !== base.origin || url.search || url.hash) return null;
    const root = base.pathname.endsWith('/') ? base.pathname : `${base.pathname}/`;
    if (!url.pathname.startsWith(root)) return null;
    const rest = url.pathname.slice(root.length);
    return rest && !rest.includes('/') ? id : null;
  } catch {
    return null;
  }
}

export const FeaturePolicyMiddleware = ({
  baseUrl = process.env.SEMAPPS_HOME_URL,
  enabled = isFederationEnabled()
}: { baseUrl?: string; enabled?: boolean } = {}) => ({
  name: 'FeaturePolicyMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || action.name !== 'ldp.api.get') return next;
    return async (ctx: unknown) => {
      const result = await next(ctx);
      if (!wantsActivityStreams(ctx)) return result;
      let doc: unknown = result;
      const asString = typeof result === 'string';
      if (asString) {
        // Most reads are not actors: skip the parse unless the document names an inbox.
        if (!(result as string).trimStart().startsWith('{') || !(result as string).includes('"inbox"')) return result;
        try {
          doc = JSON.parse(result as string);
        } catch {
          return result;
        }
      } else if (!result || typeof result !== 'object' || Array.isArray(result) || Buffer.isBuffer(result)) {
        return result;
      }
      const webId = podActorIdOf(doc, baseUrl);
      if (!webId) return result;
      let approval: FeaturesApproval = 'manual';
      try {
        const answer = (await (ctx as CallingContext).call('starter-packs.featureApproval', { webId })) as {
          approval?: unknown;
        } | null;
        if (answer?.approval === 'automatic' || answer?.approval === 'manual') approval = answer.approval;
      } catch {
        // manualApproval: see above.
      }
      const presented = withFeaturePolicy(doc as JsonRecord, approval);
      varyOnAccept(ctx);
      return asString ? JSON.stringify(presented) : presented;
    };
  }
});

export default FeaturePolicyMiddleware;
