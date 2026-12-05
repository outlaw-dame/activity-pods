'use strict';

/**
 * FEP-044f QuoteAuthorization stamps: where they are kept, and how they are served.
 *
 * When the author of a post approves a quote of it (services/quote-authorization.service.js), the stamp is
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

const { ControlledContainerMixin, getDatasetFromUri } = require('@semapps/ldp');
const { MIME_TYPES } = require('@semapps/mime-types');
const { isSparqlSafeIri, sameIri } = require('../lib/actor-binding.mts');
const {
  AS,
  INTERACTING_OBJECT,
  INTERACTION_TARGET,
  QUOTE_AUTHORIZATION_TYPE,
  STAMPS_PATH,
  STAMPS_SERVICE,
  quoteAuthorizationContext,
  stampResource
} = require('../lib/quote-authorization.mts');

const LDP_CONTAINS = 'http://www.w3.org/ns/ldp#contains';

module.exports = {
  name: STAMPS_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: STAMPS_PATH,
    acceptedTypes: [QUOTE_AUTHORIZATION_TYPE],
    excludeFromMirror: true,
    // The container itself is the owner's only (its listing is no one else's business); each stamp is public.
    permissions: {},
    newResourcesPermissions: {
      anon: {
        read: true
      }
    }
  },
  created() {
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
      handler(ctx) {
        const { jsonContext, ...params } = ctx.params;
        return ctx.call('ldp.resource.get', {
          accept: this.settings.accept,
          ...params,
          jsonContext: jsonContext || quoteAuthorizationContext()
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
      async handler(ctx) {
        const { authorUri, quotePostUri, quotedObjectUri } = ctx.params;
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
    systemOpts(authorUri) {
      return { meta: { webId: 'system', dataset: getDatasetFromUri(authorUri), skipObjectsWatcher: true } };
    },

    async findOrCreateStamp(ctx, { authorUri, quotePostUri, quotedObjectUri }) {
      const containerUri = await this.ensureStampContainer(ctx, authorUri);
      const existing = await this.findStamp(ctx, { containerUri, authorUri, quotePostUri, quotedObjectUri });
      if (existing) return existing;
      const stampUri = await ctx.call(
        'ldp.container.post',
        {
          containerUri,
          resource: stampResource({ authorUri, quotePostUri, quotedObjectUri }),
          contentType: MIME_TYPES.JSON,
          webId: 'system'
        },
        this.systemOpts(authorUri)
      );
      if (typeof stampUri !== 'string' || stampUri.length === 0) throw new Error('The stamp was not stored');
      return stampUri;
    },

    /** The author's stamps container, created if their Pod predates this service. */
    async ensureStampContainer(ctx, authorUri) {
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
    async findStamp(ctx, { containerUri, authorUri, quotePostUri, quotedObjectUri }) {
      const rows = await ctx.call(
        'triplestore.query',
        {
          query: `
            SELECT ?stamp
            WHERE {
              <${containerUri}> <${LDP_CONTAINS}> ?stamp .
              ?stamp a <${QUOTE_AUTHORIZATION_TYPE}> ;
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
};
