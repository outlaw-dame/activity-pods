/**
 * TrustEvaluatorMiddleware
 *
 * Hooks activitypub.inbox.post. Evaluates incoming activities against the
 * recipient's enabled trust-source records and either logs the verdict
 * (observe mode) or enforces it by blocking the inbox post (enforce mode).
 *
 * Configuration via environment variables:
 *   TRUST_EVAL_MODE            'observe' (default) | 'enforce'
 *   TRUST_EVAL_BLOCK_THRESHOLD  float 0–1 (default 0.9)
 *     In enforce mode, an enabled filter-scoped trust source whose weight
 *     meets or exceeds this threshold blocks the activity when the source
 *     applies to it (see sourceMembership below).
 *
 * Only domain-blocklist sources with a domain pattern are evaluated against
 * the activity here: they apply when the actor's host is that domain or one
 * of its subdomains (utils/domain-blocks.mts). Other source types (relays,
 * lists, labelers, Fediseer, remote blocklist URLs) publish data this
 * middleware does not read, so they are logged as scope-only matches and
 * never block on their own.
 */

import moleculer from 'moleculer';
import { getDatasetFromUri } from '@semapps/ldp';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { parseDomainPattern, hostOf, domainPatternMatchesHost } from '../utils/domain-blocks.mts';

const { Errors } = moleculer;

type JsonRecord = Record<string, unknown>;
type Loose = JsonRecord | null | undefined;
/** A trust source as ldp.resource.get returns it, compacted with CONTEXT. */
type TrustSource = JsonRecord;
/** The parts of a Moleculer broker the helpers use. */
export interface TrustBroker {
  call: (action: string, params: JsonRecord) => Promise<unknown>;
}
interface Logger {
  info: (message: string, details?: unknown) => void;
  warn: (message: string, details?: unknown) => void;
  debug: (message: string, details?: unknown) => void;
}
/** The parts of a Moleculer Context the middleware reads. */
interface TrustContext {
  params: JsonRecord;
  broker: TrustBroker & { emit: (event: string, payload: unknown) => void; logger: Logger };
}
type ActionHandler = (ctx: TrustContext) => unknown;
interface TrustMatch {
  trustSourceUri: unknown;
  source: unknown;
  sourceType: unknown;
  weight: number;
  matchedScopes: string[];
  evaluated: boolean;
}
export interface TrustEvaluation {
  activityId: unknown;
  actorUri: unknown;
  activityType: string | null;
  recipientWebId: string;
  matches: TrustMatch[];
  enabledCount: number;
  shouldBlock: boolean;
}

const TRUST_SOURCE_CLASS = 'https://activitypods.org/ns/core#TrustSource';

const CONTEXT = {
  apods: 'https://activitypods.org/ns/core#',
  dc: 'http://purl.org/dc/terms/',
  type: '@type',
  id: '@id',
  source: 'apods:source',
  sourceType: 'apods:sourceType',
  enabled: 'apods:enabled',
  weight: 'apods:weight',
  scopes: 'apods:scopes',
  name: 'apods:name',
  description: 'apods:description'
};

// --- JSON-LD normalization helpers ------------------------------------

const scalarValue = (val: unknown): unknown =>
  val && typeof val === 'object' && '@value' in val ? (val as JsonRecord)['@value'] : val;

const normalizeBoolean = (val: unknown) => {
  const s = scalarValue(val);
  return s === true || s === 'true';
};

const normalizeNumber = (val: unknown, fallback = 1) => {
  const s = scalarValue(val);
  const n = typeof s === 'number' ? s : Number(s);
  return Number.isFinite(n) ? n : fallback;
};

const normalizeScopes = (val: unknown): string[] => {
  if (!val) return [];
  const s = scalarValue(val);
  if (Array.isArray(s)) return s.map(v => String(scalarValue(v)));
  if (typeof s === 'string') return [s];
  return [];
};

const normalizeType = (val: unknown): string | null => {
  if (!val) return null;
  if (Array.isArray(val)) return normalizeType(val[0]);
  return String(val);
};

// --- Activity-to-scope mapping ----------------------------------------

const CONTENT_OBJECT_TYPES = new Set<unknown>([
  'Note',
  'Article',
  'Video',
  'Image',
  'Audio',
  'Page',
  'Event',
  'Question',
  'as:Note',
  'as:Article',
  'as:Video',
  'as:Image',
  'as:Audio',
  'as:Page',
  'as:Event',
  'as:Question'
]);

const FILTER_SCOPES = new Set<string>(['filter:content', 'filter:actor']);

/**
 * Returns the set of trust-source scopes relevant to an activity.
 */
const activityRelevantScopes = (activity: JsonRecord) => {
  const type = normalizeType(activity.type || activity['@type']);
  const objectType = normalizeType(
    activity.object && typeof activity.object === 'object'
      ? (activity.object as JsonRecord).type || (activity.object as JsonRecord)['@type']
      : null
  );

  const scopes = new Set<string>();

  if (type === 'Create' || type === 'Update') {
    if (CONTENT_OBJECT_TYPES.has(objectType)) {
      scopes.add('filter:content');
      scopes.add('label:content');
      scopes.add('rank:down');
      scopes.add('rank:up');
    }
  }

  if (type === 'Announce') {
    scopes.add('filter:content');
    scopes.add('label:content');
    scopes.add('rank:down');
    scopes.add('rank:up');
  }

  if (activity.actor) {
    scopes.add('filter:actor');
    scopes.add('label:actor');
  }

  return scopes;
};

// --- Trust sources ---------------------------------------------------

/**
 * Loads the enabled trust sources stored in a pod (JSON-LD compacted with
 * CONTEXT). Returns [] when there are none.
 *
 * By default a source that cannot be read is left out, so inbound evaluation
 * goes on with the others. With `strict: true` an unreadable source throws
 * instead (TRUST_SOURCE_UNREADABLE): callers that treat the result as the
 * complete list of the owner's blocks (an import following accounts, an
 * account move following a new account) must fail closed rather than act on
 * a partial list.
 */
export async function loadEnabledTrustSources(
  broker: TrustBroker,
  webId: string,
  { strict = false }: { strict?: boolean } = {}
): Promise<TrustSource[]> {
  const u = new URL(webId);
  u.hash = '';
  const base = u.toString().replace(/\/?$/, '/');
  const dataBase = `${base}data/`;
  const dataset = getDatasetFromUri(webId);

  const rows = (await broker.call('triplestore.query', {
    query: sanitizeSparqlQuery`
      SELECT DISTINCT ?resource
      WHERE {
        ?resource a <${TRUST_SOURCE_CLASS}> .
        FILTER(STRSTARTS(STR(?resource), "${dataBase}"))
      }
    `,
    dataset,
    webId: 'system'
  })) as { resource?: { value?: string } }[] | null | undefined;

  if (!rows || rows.length === 0) return [];

  const uris = rows.map(row => row?.resource?.value).filter(Boolean);

  const trustSources = (
    await Promise.all(
      uris.map(async resourceUri => {
        let trustSource: TrustSource | null = null;
        let failure: unknown = null;
        try {
          trustSource = (await broker.call('ldp.resource.get', {
            resourceUri,
            webId: 'system',
            accept: 'application/ld+json',
            jsonContext: CONTEXT
          })) as TrustSource | null;
        } catch (error) {
          failure = error;
        }
        if (!trustSource && strict) {
          throw Object.assign(
            new Errors.MoleculerError('A trust source could not be read', 503, 'TRUST_SOURCE_UNREADABLE', {
              resourceUri
            }),
            failure ? { cause: failure } : {}
          );
        }
        return trustSource;
      })
    )
  ).filter(Boolean) as TrustSource[];

  return trustSources.filter(ts => normalizeBoolean(ts.enabled));
}

/**
 * Whether a trust source applies to an actor:
 *   applies    the source's verdict concerns this actor
 *   evaluated  membership was actually checked here (only then may it block)
 */
const sourceMembership = (trustSource: TrustSource, actorHost: string | null) => {
  const sourceType = scalarValue(trustSource.sourceType);
  if (sourceType === 'domain-blocklist') {
    const source = scalarValue(trustSource.source);
    // A remote blocklist URL is not fetched here, so it cannot match.
    if (!parseDomainPattern(source)) return { applies: false, evaluated: false };
    return { applies: domainPatternMatchesHost(source, actorHost), evaluated: true };
  }
  return { applies: true, evaluated: false };
};

/**
 * Returns the first enabled domain-blocklist source with the filter:actor
 * scope whose domain covers the actor's host, or null. Used where a pod acts
 * on someone's behalf (an account move following a new account) and must not
 * reach a domain its owner blocked, so by default it reads the sources in
 * strict mode: an unreadable source throws instead of reading as "not blocked".
 */
export async function findActorDomainBlock(
  broker: TrustBroker,
  webId: string,
  actorUri: unknown,
  { strict = true }: { strict?: boolean } = {}
): Promise<TrustSource | null> {
  const host = hostOf(actorUri);
  if (!host) return null;
  const sources = await loadEnabledTrustSources(broker, webId, { strict });
  return (
    sources.find(
      ts =>
        scalarValue(ts.sourceType) === 'domain-blocklist' &&
        normalizeScopes(ts.scopes).includes('filter:actor') &&
        domainPatternMatchesHost(scalarValue(ts.source), host)
    ) || null
  );
}

export const resolveTrustEvalMode = (value = process.env.TRUST_EVAL_MODE): 'enforce' | 'observe' =>
  value === 'enforce' ? 'enforce' : 'observe';

// --- Core evaluation --------------------------------------------------

/**
 * Loads the recipient's enabled trust sources and evaluates the activity.
 * Returns null if the recipient has no enabled trust sources.
 *
 * @returns {Promise<{
 *   activityId: string, actorUri: string, activityType: string,
 *   recipientWebId: string, matches: object[], enabledCount: number,
 *   shouldBlock: boolean
 * }|null>}
 */
export async function evaluateActivity(ctx: TrustContext, blockThreshold: number): Promise<TrustEvaluation | null> {
  const { collectionUri, ...activity } = ctx.params;
  // The trust sources are the recipient's: the owner of the inbox. ctx.meta.webId is the sender once an
  // HTTP signature is verified, a remote actor with no dataset here.
  if (typeof collectionUri !== 'string') return null;
  const webId = await ctx.broker.call('activitypub.collection.getOwner', { collectionUri, collectionKey: 'inbox' });
  if (typeof webId !== 'string' || !/^https?:\/\//u.test(webId)) return null;

  const activityId = activity.id || activity['@id'];
  const actorUri =
    typeof activity.actor === 'string'
      ? activity.actor
      : (activity.actor as Loose)?.id || (activity.actor as Loose)?.['@id'];
  const activityType = normalizeType(activity.type || activity['@type']);
  const actorHost = hostOf(actorUri);

  const enabledSources = await loadEnabledTrustSources(ctx.broker, webId);
  if (enabledSources.length === 0) return null;

  const relevantScopes = activityRelevantScopes(activity);

  const matches = enabledSources.flatMap((ts): TrustMatch[] => {
    const tsScopes = normalizeScopes(ts.scopes);
    const hit = tsScopes.filter(s => relevantScopes.has(s));
    if (hit.length === 0) return [];
    const membership = sourceMembership(ts, actorHost);
    if (!membership.applies) return [];
    return [
      {
        trustSourceUri: ts['@id'] || ts.id,
        source: scalarValue(ts.source),
        sourceType: scalarValue(ts.sourceType),
        weight: normalizeNumber(ts.weight),
        matchedScopes: hit,
        evaluated: membership.evaluated
      }
    ];
  });

  // shouldBlock: an evaluated source applies, has a filter scope AND weight >= threshold
  const shouldBlock = matches.some(
    m => m.evaluated && normalizeNumber(m.weight) >= blockThreshold && m.matchedScopes.some(s => FILTER_SCOPES.has(s))
  );

  return {
    activityId,
    actorUri,
    activityType,
    recipientWebId: webId,
    matches,
    enabledCount: enabledSources.length,
    shouldBlock
  };
}

// --- Middleware --------------------------------------------------------

export const TrustEvaluatorMiddleware = ({
  mode = process.env.TRUST_EVAL_MODE || 'observe',
  blockThreshold = Number(process.env.TRUST_EVAL_BLOCK_THRESHOLD) || 0.9
}: { mode?: string; blockThreshold?: number } = {}) => ({
  name: 'TrustEvaluatorMiddleware',

  localAction: (next: ActionHandler, action: { name: string }) => {
    if (action.name !== 'activitypub.inbox.post') return next;

    const isEnforce = mode === 'enforce';

    return async (ctx: TrustContext) => {
      let evalResult: TrustEvaluation | null = null;

      try {
        evalResult = await evaluateActivity(ctx, blockThreshold);
      } catch (err) {
        ctx.broker.logger.warn('[TrustEval] evaluation error (non-fatal)', { error: (err as Error).message });
      }

      // In enforce mode: block BEFORE storing the activity
      if (isEnforce && evalResult?.shouldBlock) {
        const blockPayload = {
          activityId: evalResult.activityId,
          actorUri: evalResult.actorUri,
          activityType: evalResult.activityType,
          recipientWebId: evalResult.recipientWebId,
          matches: evalResult.matches
        };
        ctx.broker.emit('trust-eval.blocked', blockPayload);
        ctx.broker.logger.info('[TrustEval] ENFORCE — activity blocked by trust evaluation', blockPayload);
        throw new Errors.MoleculerError(
          'Activity blocked by trust source evaluation',
          403,
          'TRUST_EVAL_BLOCK',
          blockPayload
        );
      }

      const result = await next(ctx);

      // Log verdict after successful inbox storage
      if (evalResult && evalResult.matches.length > 0) {
        ctx.broker.logger.info(`[TrustEval] ${isEnforce ? 'ENFORCE' : 'LOG-ONLY'} — trust source match`, {
          activityId: evalResult.activityId,
          actorUri: evalResult.actorUri,
          activityType: evalResult.activityType,
          recipientWebId: evalResult.recipientWebId,
          matches: evalResult.matches,
          mode
        });
      } else if (evalResult) {
        ctx.broker.logger.debug('[TrustEval] no scope overlap for activity', {
          activityId: evalResult.activityId,
          actorUri: evalResult.actorUri,
          activityType: evalResult.activityType,
          recipientWebId: evalResult.recipientWebId,
          enabledCount: evalResult.enabledCount,
          mode
        });
      }

      return result;
    };
  }
});
