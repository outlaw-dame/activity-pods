/**
 * FEP-044f QuoteAuthorization stamps: where they are kept, and how they are served.
 *
 * When the author of a post approves a quote of it (services/quote-authorization.service.mts), the stamp is
 * stored in a container of their Pod, <pod>/data/quote-authorizations/, and its URI is the `result` of the
 * Accept. The quoting server dereferences it to check the quote, at once and again about weekly (Mastodon marks a
 * quote revoked when its stamp cannot be fetched), so each stamp:
 *  - is readable by anyone (anonymous read, set when it is created, newResourcesPermissions);
 *  - is served in the compact form FEP-044f implementations read, with the ActivityStreams context and the
 *    FEP-044f terms (the `get` of this container frames it with that context, unless the request asks for
 *    another one), over the same LDP route and with the same content type as the Pod's posts;
 *  - is created at most once per (quoting post, quoted post): a repeated QuoteRequest gets the same stamp.
 *
 * Containers are created for new Pods when they register (ldp.registry); for a Pod created before this service
 * existed, the container is created the first time one of its stamps is.
 *
 * A stamp is not federated by itself (no Create); only the Accept that names it is. Revoking one (deleting it
 * and sending Delete) is not offered yet.
 */

import { ControlledContainerMixin, getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { isSparqlSafeIri, sameIri } from '../lib/actor-binding.mts';
import {
  AS,
  INTERACTING_OBJECT,
  INTERACTION_TARGET,
  QUOTE_AUTHORIZATION_TYPE,
  STAMPS_PATH,
  STAMPS_SERVICE,
  quoteAuthorizationContext
} from '../lib/quote-authorization.mts';

/** The interaction a stamp is for. */
interface QuoteParams {
  authorUri: string;
  quotePostUri: string;
  quotedObjectUri: string;
}
/** Moleculer call options, as systemOpts gives them. */
interface CallOpts {
  meta: Record<string, unknown>;
}
/** The parts of a Moleculer Context the actions and methods use. */
interface StampsContext {
  params: Record<string, unknown>;
  call: (action: string, params: Record<string, unknown>, opts?: CallOpts) => Promise<unknown>;
}
/** The parts of the service the actions, methods and created() use. */
interface StampsServiceThis {
  settings: { accept?: string };
  issuing: Map<string, Promise<string>>;
  actions: {
    getContainerUri: (params: { webId: string }, opts: { parentCtx: StampsContext }) => Promise<unknown>;
  };
  systemOpts: (authorUri: string) => CallOpts;
  findOrCreateStamp: (ctx: StampsContext, quote: QuoteParams) => Promise<string>;
  ensureStampContainer: (ctx: StampsContext, authorUri: string) => Promise<string>;
  findStamp: (ctx: StampsContext, query: QuoteParams & { containerUri: string }) => Promise<string | null>;
}

const LDP_CONTAINS = 'http://www.w3.org/ns/ldp#contains';

/**
 * A container of stamps, one kind per service: who approved (`author`), what (`quotePostUri`: the quoting or replying
 * post) and of which post (`quotedObjectUri`).
 */
export const authorizationStampsService = ({
  name,
  path,
  type,
  context
}: {
  name: string;
  path: string;
  /** The stamps' type: its full IRI, and its compact form in `context`. */
  type: { iri: string; compact: string };
  context: () => unknown;
}) => ({
  name,
  mixins: [ControlledContainerMixin],
  settings: {
    path,
    acceptedTypes: [type.iri],
    excludeFromMirror: true,
    // The container itself is the owner's only (its listing is no one else's business); each stamp is public.
    permissions: {},
    newResourcesPermissions: {
      anon: {
        read: true
      }
    }
  },
  created(this: StampsServiceThis) {
    // <author>\n<quoting post>\n<quoted post> -> the issue in progress, so that two QuoteRequests for one quote
    // arriving together do not create two stamps.
    this.issuing = new Map();
  },
  actions: {
    /**
     * Called by the LDP API for a GET of a stamp: framed with the FEP-044f context by default, so the stored
     * resource is served in the shape quoting servers read.
     */
    get: {
      handler(this: StampsServiceThis, ctx: StampsContext) {
        const { jsonContext, ...params } = ctx.params;
        return ctx.call('ldp.resource.get', {
          accept: this.settings.accept,
          ...params,
          jsonContext: jsonContext || context()
        });
      }
    },

    /**
     * The URI of the stamp `authorUri` issued for this quote, created if there is none yet.
     * Throws when it can neither be found nor stored (the caller then sends no Accept).
     */
    issue: {
      visibility: 'public',
      params: {
        authorUri: { type: 'string', min: 1 },
        quotePostUri: { type: 'string', min: 1 },
        quotedObjectUri: { type: 'string', min: 1 }
      },
      async handler(this: StampsServiceThis, ctx: StampsContext) {
        const { authorUri, quotePostUri, quotedObjectUri } = ctx.params as unknown as QuoteParams;
        for (const iri of [authorUri, quotePostUri, quotedObjectUri]) {
          if (!isSparqlSafeIri(iri)) throw new Error(`Not a usable IRI: ${iri}`);
        }
        const key = `${authorUri}\n${quotePostUri}\n${quotedObjectUri}`;
        const pending = this.issuing.get(key);
        if (pending) return pending;
        const issue = this.findOrCreateStamp(ctx, { authorUri, quotePostUri, quotedObjectUri }).finally(() => {
          this.issuing.delete(key);
        });
        this.issuing.set(key, issue);
        return issue;
      }
    }
  },
  methods: {
    systemOpts(authorUri: string) {
      return { meta: { webId: 'system', dataset: getDatasetFromUri(authorUri), skipObjectsWatcher: true } };
    },

    async findOrCreateStamp(
      this: StampsServiceThis,
      ctx: StampsContext,
      { authorUri, quotePostUri, quotedObjectUri }: QuoteParams
    ) {
      const containerUri = await this.ensureStampContainer(ctx, authorUri);
      const existing = await this.findStamp(ctx, { containerUri, authorUri, quotePostUri, quotedObjectUri });
      if (existing) return existing;
      const stampUri = await ctx.call(
        'ldp.container.post',
        {
          containerUri,
          resource: {
            '@context': context(),
            type: type.compact,
            attributedTo: authorUri,
            interactingObject: quotePostUri,
            interactionTarget: quotedObjectUri
          },
          contentType: MIME_TYPES.JSON,
          webId: 'system'
        },
        this.systemOpts(authorUri)
      );
      if (typeof stampUri !== 'string' || stampUri.length === 0) throw new Error('The stamp was not stored');
      return stampUri;
    },

    /** The author's stamps container, created if their Pod predates this service. */
    async ensureStampContainer(this: StampsServiceThis, ctx: StampsContext, authorUri: string) {
      const containerUri = await this.actions.getContainerUri({ webId: authorUri }, { parentCtx: ctx });
      if (typeof containerUri !== 'string' || !isSparqlSafeIri(containerUri)) {
        throw new Error(`No stamps container for ${authorUri}`);
      }
      const opts = this.systemOpts(authorUri);
      if (!(await ctx.call('ldp.container.exist', { containerUri }, opts))) {
        await ctx.call('ldp.container.createAndAttach', { containerUri, webId: authorUri }, opts);
      }
      return containerUri;
    },

    /** The stamp already issued for this quote, if any. */
    async findStamp(
      this: StampsServiceThis,
      ctx: StampsContext,
      { containerUri, authorUri, quotePostUri, quotedObjectUri }: QuoteParams & { containerUri: string }
    ) {
      const rows = await ctx.call(
        'triplestore.query',
        {
          query: `
            SELECT ?stamp
            WHERE {
              <${containerUri}> <${LDP_CONTAINS}> ?stamp .
              ?stamp a <${type.iri}> ;
                <${AS}attributedTo> <${authorUri}> ;
                <${INTERACTING_OBJECT}> <${quotePostUri}> ;
                <${INTERACTION_TARGET}> <${quotedObjectUri}> .
            }
            ORDER BY ?stamp
            LIMIT 1
          `,
          accept: MIME_TYPES.JSON,
          dataset: getDatasetFromUri(authorUri),
          webId: 'system'
        },
        this.systemOpts(authorUri)
      );
      const stampUri = Array.isArray(rows) ? rows[0]?.stamp?.value : null;
      return typeof stampUri === 'string' && !sameIri(stampUri, containerUri) ? stampUri : null;
    }
  }
});

export const QuoteAuthorizationStampsService = authorizationStampsService({
  name: STAMPS_SERVICE,
  path: STAMPS_PATH,
  type: { iri: QUOTE_AUTHORIZATION_TYPE, compact: 'QuoteAuthorization' },
  context: quoteAuthorizationContext
});

// Moleculer's service loader reads the default export.
export default QuoteAuthorizationStampsService;
