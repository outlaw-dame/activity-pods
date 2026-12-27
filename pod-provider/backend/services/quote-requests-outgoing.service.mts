/**
 * FEP-044f: Consent-respecting quote posts — asking to quote (the requester's side).
 *
 * When someone quotes a post from another server, their Pod asks that post's author for approval, as Mastodon 4.5,
 * GoToSocial and Misskey forks do:
 *
 *   Us     → QuoteRequest { object: quotedPostUri, instrument: quotePostUri }   to the quoted post's author
 *   Author → Accept { object: <our QuoteRequest>, result: <QuoteAuthorization stamp URI> }
 *   Us     → Update of the quote post with quoteAuthorization: <stamp URI>, to the post's audience
 *
 * Without the request a Mastodon server keeps the quote pending and shows the post without the quote: Mastodon
 * approves a quote of one of its own posts only when it receives the request. The stamp on the updated post lets
 * any other server check the approval.
 *
 * A Reject, or no answer, leaves the post as it is (the quote stays pending there). Quotes of posts on this
 * provider are left to the quoted Pod's own QuoteRequest handling (services/quote-authorization.service.mts).
 * Off switch: POD_QUOTE_REQUESTS=false.
 */
import { ActivitiesHandlerMixin } from '@semapps/activitypub';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import {
  authorsOf,
  iriOf,
  isQuoteRequestType,
  quoteAuthorizationContext,
  quotedIrisOf,
  valueOf
} from '../lib/quote-authorization.mts';

type JsonRecord = Record<string, unknown>;
type ApDocument = JsonRecord;

interface CallOptions {
  meta?: JsonRecord;
}
interface QuoteRequestsContext {
  call<T = unknown>(action: string, params?: JsonRecord, opts?: CallOptions): Promise<T>;
}
interface QuoteRequestsThis {
  settings: { baseUrl: string; enabled: boolean };
  logger: { info: (...args: unknown[]) => void; warn: (...args: unknown[]) => void };
  ownerMeta(ownerUri: string): JsonRecord;
}

const isObject = (value: unknown): value is JsonRecord =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const listOf = (value: unknown): unknown[] => (Array.isArray(value) ? value : value == null ? [] : [value]);
const typesOf = (value: unknown): string[] => (isObject(value) ? listOf(value.type ?? value['@type']).map(String) : []);
const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error));

const QUOTE_AUTHORIZATION_KEYS = ['quoteAuthorization', 'https://w3id.org/fep/044f#quoteAuthorization'];
const POST_TYPES = new Set(['Note', 'Article', 'Page', 'Question']);

export const isQuoteRequestsEnabled = (env: NodeJS.ProcessEnv = process.env): boolean =>
  String(env.POD_QUOTE_REQUESTS ?? '')
    .trim()
    .toLowerCase() !== 'false';

function sameOrigin(uri: string, base: string): boolean {
  try {
    return new URL(uri).origin === new URL(base).origin;
  } catch {
    return false;
  }
}

/** The quote post a Create carries, with the one remote post it quotes, or null. */
export function remoteQuoteOf(
  activity: unknown,
  baseUrl: string
): { post: JsonRecord; postUri: string; quotedUri: string } | null {
  if (!typesOf(activity).includes('Create')) return null;
  const post = (activity as JsonRecord).object;
  if (!isObject(post) || !typesOf(post).some(type => POST_TYPES.has(type))) return null;
  const postUri = iriOf(post);
  if (!postUri) return null;
  if (valueOf(post, QUOTE_AUTHORIZATION_KEYS) !== undefined) return null;
  const quoted = [...new Set(quotedIrisOf(post))];
  if (quoted.length !== 1) return null;
  const quotedUri = quoted[0]!;
  if (!/^https:\/\//.test(quotedUri) || sameOrigin(quotedUri, baseUrl)) return null;
  return { post, postUri, quotedUri };
}

export const QuoteRequestsOutgoingService = {
  name: 'activitypub.quote-requests-outgoing',
  mixins: [ActivitiesHandlerMixin],
  settings: {
    baseUrl: process.env.SEMAPPS_HOME_URL || '',
    enabled: isQuoteRequestsEnabled()
  },

  activities: {
    /** A quote of another server's post leaves the outbox: ask its author for approval. */
    remoteQuote: {
      async match(this: QuoteRequestsThis, activity: ApDocument | null | undefined) {
        return {
          match: this.settings.enabled && remoteQuoteOf(activity, this.settings.baseUrl) !== null,
          dereferencedActivity: activity
        };
      },

      async onEmit(this: QuoteRequestsThis, ctx: QuoteRequestsContext, activity: ApDocument, actorUri: string) {
        const quote = remoteQuoteOf(activity, this.settings.baseUrl);
        if (!quote) return;
        const context = { quotePost: quote.postUri, quoted: quote.quotedUri };
        let author: string | null = null;
        try {
          const quoted = await ctx.call<ApDocument>(
            'ldp.remote.get',
            { resourceUri: quote.quotedUri, accept: MIME_TYPES.JSON },
            { meta: this.ownerMeta(actorUri) }
          );
          author = authorsOf(quoted)[0] ?? null;
        } catch (error) {
          this.logger.warn('[quote-requests] could not read the quoted post; not asking', {
            ...context,
            error: errorMessage(error)
          });
          return;
        }
        if (!author || author === actorUri) return;
        const outbox = (await ctx.call<ApDocument | null>('activitypub.actor.get', { actorUri }).catch(() => null))
          ?.outbox;
        if (typeof outbox !== 'string') return;
        await ctx.call(
          'activitypub.outbox.post',
          {
            collectionUri: outbox,
            '@context': quoteAuthorizationContext(),
            type: 'QuoteRequest',
            actor: actorUri,
            object: quote.quotedUri,
            instrument: quote.postUri,
            to: author
          },
          { meta: this.ownerMeta(actorUri) }
        );
        this.logger.info('[quote-requests] asked to quote', { ...context, author });
      }
    },

    /** The quoted post's author approved: put the stamp on the quote post and tell its audience. */
    quoteApproved: {
      async match(this: QuoteRequestsThis, activity: ApDocument | null | undefined) {
        const accepted =
          this.settings.enabled &&
          typesOf(activity).includes('Accept') &&
          Boolean(iriOf((activity as JsonRecord)?.result));
        return { match: accepted, dereferencedActivity: activity };
      },

      async onReceive(this: QuoteRequestsThis, ctx: QuoteRequestsContext, activity: ApDocument, recipientUri: string) {
        const requestUri = iriOf(activity.object);
        const stampUri = iriOf(activity.result);
        const approver = iriOf(activity.actor);
        if (!requestUri || !stampUri || !approver || !sameOrigin(requestUri, this.settings.baseUrl)) return;
        const meta = this.ownerMeta(recipientUri);
        // Our own request, as stored: it names the quote post and who was asked.
        const request = await ctx
          .call<ApDocument>('ldp.resource.get', { resourceUri: requestUri, accept: MIME_TYPES.JSON, webId: 'system' })
          .catch(() => null);
        if (!request || !isQuoteRequestType(request.type ?? request['@type'])) return;
        if (iriOf(request.actor) !== recipientUri) return;
        if (!listOf(request.to).map(iriOf).includes(approver)) return;
        const postUri = iriOf(request.instrument);
        // The stamp is the approver's to give: it must be on the approver's server.
        if (!postUri || !sameOrigin(stampUri, approver)) return;

        const post = await ctx
          .call<ApDocument>(
            'ldp.resource.get',
            { resourceUri: postUri, accept: MIME_TYPES.JSON, webId: recipientUri },
            { meta }
          )
          .catch(() => null);
        if (!post || iriOf(post.attributedTo) !== recipientUri) return;
        if (valueOf(post, QUOTE_AUTHORIZATION_KEYS) !== undefined) return; // already stamped
        // The approval is for the post the request named: if the quote was edited to another post (or
        // dropped) since, the stamp would authorize something else, so a late approval is ignored.
        const requested = iriOf(request.object);
        if (!requested || !quotedIrisOf(post).includes(requested)) {
          this.logger.info('[quote-requests] approval for a quote the post no longer makes; ignored', {
            quotePost: postUri,
            requested
          });
          return;
        }
        const outbox = (
          await ctx.call<ApDocument | null>('activitypub.actor.get', { actorUri: recipientUri }).catch(() => null)
        )?.outbox;
        if (typeof outbox !== 'string') return;
        const stored = { ...post };
        delete stored['@context'];
        await ctx.call(
          'activitypub.outbox.post',
          {
            collectionUri: outbox,
            type: 'Update',
            actor: recipientUri,
            object: { ...stored, id: postUri, quoteAuthorization: stampUri },
            to: post.to,
            cc: post.cc
          },
          { meta }
        );
        this.logger.info('[quote-requests] quote approved', { quotePost: postUri, stamp: stampUri });
      }
    }
  },

  methods: {
    /** Calls made as the Pod's owner, for what their own post needs (no app or person token comes with it). */
    ownerMeta(ownerUri: string): JsonRecord {
      return { webId: ownerUri, impersonatedUser: undefined, dataset: getDatasetFromUri(ownerUri) };
    }
  }
};

export default QuoteRequestsOutgoingService;
