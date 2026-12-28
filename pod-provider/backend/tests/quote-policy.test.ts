/**
 * Quote posts and quote policies must survive storage and be served under the keys Mastodon reads
 * (utils/quote-jsonld-terms.mts), and a post made in a Pod that states no quote policy gets Mastodon's default
 * (utils/quote-policy.mts, middlewares/quote-policy.mts).
 */
jest.mock('../config/config', () => ({ AUTH_ACCOUNTS_DATASET: 'settings' }));

const jsonld = require('jsonld');
const { ProviderOntologiesService: ontologies } = require('../services/core/ontologies.mts');
const { quoteTerms } = require('../utils/quote-jsonld-terms.mts');
const {
  AS_PUBLIC,
  statedQuotePolicy,
  withDefaultQuotePolicyOnActivity,
  isDefaultQuotePolicyEnabled
} = require('../utils/quote-policy.mts');
const { QuotePolicyMiddleware } = require('../middlewares/quote-policy.mts');

const AS = 'https://www.w3.org/ns/activitystreams';
const asContext = require('../config/context-as.json');

interface Ontology {
  prefix: string;
  namespace: string;
  preserveContextUri?: boolean;
  jsonldContext?: unknown;
}
type JsonLdNode = Record<string, any>;

const podContext = (ontologyList: Ontology[]) => {
  const local: Record<string, unknown> = {};
  for (const ontology of ontologyList) {
    if (ontology.preserveContextUri) continue;
    local[ontology.prefix] = ontology.namespace;
    if (ontology.jsonldContext && typeof ontology.jsonldContext === 'object')
      Object.assign(local, ontology.jsonldContext);
  }
  return [AS, local];
};

const documentLoader = async (url: string) => {
  if (url === AS) return { contextUrl: null, documentUrl: url, document: asContext };
  throw new Error(`unexpected context fetch: ${url}`);
};

const QUOTED = 'https://mastodon.example/users/bob/statuses/1';
const quotePost = (context: unknown) => ({
  '@context': context,
  id: 'https://pod.example/alice/data/as/note/q1',
  type: 'Note',
  attributedTo: 'https://pod.example/alice',
  content: 'Look at this',
  to: [AS_PUBLIC],
  quote: QUOTED,
  quoteUrl: QUOTED,
  _misskey_quote: QUOTED,
  interactionPolicy: { canQuote: { automaticApproval: [AS_PUBLIC] } }
});

describe('quote and interaction policy terms', () => {
  const registered: Ontology[] = ontologies.settings.ontologies;

  test('the pod registers them', () => {
    expect(registered).toContain(quoteTerms);
  });

  test('without them, the quote and the policy are lost when stored', async () => {
    const quads = await jsonld.toRDF(quotePost(podContext(registered.filter(o => o !== quoteTerms))), {
      format: 'application/n-quads',
      documentLoader
    });
    expect(quads).not.toContain('044f#quote');
    expect(quads).not.toContain('interactionPolicy');
  });

  test('with them, both are stored and read back under the keys Mastodon reads', async () => {
    const context = podContext(registered);
    const quads = await jsonld.toRDF(quotePost(context), { format: 'application/n-quads', documentLoader });
    expect(quads).toContain(`<https://w3id.org/fep/044f#quote> <${QUOTED}>`);
    expect(quads).toContain('<https://misskey-hub.net/ns#_misskey_quote>');
    expect(quads).toContain(
      '<https://gotosocial.org/ns#automaticApproval> <https://www.w3.org/ns/activitystreams#Public>'
    );

    const back = await jsonld.compact(await jsonld.fromRDF(quads, { format: 'application/n-quads' }), context, {
      documentLoader
    });
    const nodes: JsonLdNode[] = back['@graph'] || [back];
    const post = nodes.find(node => node.type === 'Note') as JsonLdNode;
    expect(post.quote).toBe(QUOTED);
    expect(post.quoteUrl).toBe(QUOTED);
    expect(post._misskey_quote).toBe(QUOTED);
    // The policy is a blank node; compacted from RDF it is either embedded or a reference into the graph.
    const policyRef = post.interactionPolicy;
    const policy =
      typeof policyRef === 'object' && !policyRef.id
        ? policyRef
        : nodes.find(n => n.id === (policyRef.id ?? policyRef));
    const canQuoteRef = policy.canQuote;
    const canQuote =
      typeof canQuoteRef === 'object' && !canQuoteRef.id
        ? canQuoteRef
        : nodes.find(n => n.id === (canQuoteRef.id ?? canQuoteRef));
    expect([].concat(canQuote.automaticApproval)).toEqual(['as:Public']);
  });
});

describe('default quote policy', () => {
  const create = (to: string[], extra: Record<string, unknown> = {}) => ({
    type: 'Create',
    actor: 'https://pod.example/alice',
    to,
    object: { type: 'Note', attributedTo: 'https://pod.example/alice', content: 'hi', to, ...extra }
  });

  test('a public post anyone may quote', () => {
    const out = withDefaultQuotePolicyOnActivity(create([AS_PUBLIC]));
    expect(out.object.interactionPolicy).toEqual({ canQuote: { automaticApproval: [AS_PUBLIC] } });
  });

  test('an unlisted post (public in cc) anyone may quote', () => {
    const activity = { ...create([]), cc: [AS_PUBLIC] };
    expect(withDefaultQuotePolicyOnActivity(activity).object.interactionPolicy.canQuote.automaticApproval).toEqual([
      AS_PUBLIC
    ]);
  });

  test('a followers-only post only its author may quote', () => {
    const out = withDefaultQuotePolicyOnActivity(create(['https://pod.example/alice/followers']));
    expect(out.object.interactionPolicy).toEqual({ canQuote: { automaticApproval: ['https://pod.example/alice'] } });
  });

  test('a stated policy is kept, in any spelling', () => {
    const stated = create([AS_PUBLIC], { interactionPolicy: { canQuote: { automaticApproval: [] } } });
    expect(withDefaultQuotePolicyOnActivity(stated)).toBe(stated);
    const prefixed = create([AS_PUBLIC], {
      'gts:interactionPolicy': { 'gts:canQuote': { manualApproval: [AS_PUBLIC] } }
    });
    expect(withDefaultQuotePolicyOnActivity(prefixed)).toBe(prefixed);
  });

  test('other policies on the post are kept beside the default', () => {
    const out = withDefaultQuotePolicyOnActivity(
      create([AS_PUBLIC], { interactionPolicy: { canLike: { automaticApproval: [AS_PUBLIC] } } })
    );
    expect(out.object.interactionPolicy.canLike).toEqual({ automaticApproval: [AS_PUBLIC] });
    expect(out.object.interactionPolicy.canQuote).toEqual({ automaticApproval: [AS_PUBLIC] });
  });

  test('activities that carry no post are left alone', () => {
    const like = { type: 'Like', actor: 'https://pod.example/alice', object: QUOTED };
    expect(withDefaultQuotePolicyOnActivity(like)).toBe(like);
    const profile = {
      type: 'Update',
      actor: 'https://pod.example/alice',
      object: { type: 'Person', id: 'https://pod.example/alice' }
    };
    expect(withDefaultQuotePolicyOnActivity(profile)).toBe(profile);
  });

  test("a client's own context gets the policy's terms, so the policy is not dropped when stored", async () => {
    const activity = { '@context': AS, ...create([AS_PUBLIC]) };
    const out = withDefaultQuotePolicyOnActivity(activity);
    expect(out['@context']).toEqual([AS, expect.objectContaining({ interactionPolicy: expect.anything() })]);
    const [expanded] = await jsonld.expand(out, { documentLoader });
    const note = expanded[`${AS}#object`][0];
    const policy = note['https://gotosocial.org/ns#interactionPolicy'];
    expect(policy).toBeDefined();
    expect(
      policy[0]['https://gotosocial.org/ns#canQuote'][0]['https://gotosocial.org/ns#automaticApproval'][0]['@id']
    ).toBe(AS_PUBLIC);
    // Without the added terms the same document loses the policy.
    const [bare] = await jsonld.expand({ ...out, '@context': AS }, { documentLoader });
    expect(bare[`${AS}#object`][0]['https://gotosocial.org/ns#interactionPolicy']).toBeUndefined();
  });

  test('a bare post sent to the outbox gets the default too, as the outbox wraps it in a Create', () => {
    const bare = { type: 'Note', attributedTo: 'https://pod.example/alice', content: 'hi', to: [AS_PUBLIC] };
    const out = withDefaultQuotePolicyOnActivity(bare);
    expect(out.type).toBe('Note');
    expect(out.interactionPolicy).toEqual({ canQuote: { automaticApproval: [AS_PUBLIC] } });
    const followersOnly = withDefaultQuotePolicyOnActivity({ ...bare, to: ['https://pod.example/alice/followers'] });
    expect(followersOnly.interactionPolicy.canQuote.automaticApproval).toEqual(['https://pod.example/alice']);
    const withContext = withDefaultQuotePolicyOnActivity({ '@context': AS, ...bare });
    expect(withContext['@context']).toEqual([AS, expect.objectContaining({ canQuote: expect.anything() })]);
    const stated = { ...bare, interactionPolicy: { canQuote: { automaticApproval: [] } } };
    expect(withDefaultQuotePolicyOnActivity(stated)).toBe(stated);
  });

  test('an activity with no context of its own is left to the provider context', () => {
    expect('@context' in withDefaultQuotePolicyOnActivity(create([AS_PUBLIC]))).toBe(false);
  });

  test('a stored policy is read back as stated', () => {
    expect(statedQuotePolicy({ interactionPolicy: { canQuote: { automaticApproval: [] } } })).toEqual({
      automaticApproval: []
    });
    expect(statedQuotePolicy({ type: 'Note' })).toBeNull();
  });

  test('the off switch', () => {
    expect(isDefaultQuotePolicyEnabled({})).toBe(true);
    expect(isDefaultQuotePolicyEnabled({ POD_DEFAULT_QUOTE_POLICY: 'false' })).toBe(false);
  });
});

describe('QuotePolicyMiddleware', () => {
  const run = async (params: Record<string, unknown>, stored: unknown = null) => {
    const seen: unknown[] = [];
    const handler = QuotePolicyMiddleware({ enabled: true }).localAction(
      async (ctx: any) => {
        seen.push(ctx.params);
        return ctx.params;
      },
      { name: 'activitypub.outbox.post' }
    );
    const ctx = {
      params,
      call: jest.fn(async () => {
        if (stored === null) throw new Error('not found');
        return stored;
      })
    };
    await handler(ctx);
    return { params: seen[0] as any, call: ctx.call };
  };

  test('adds the default to a new post and keeps the collection', async () => {
    const { params } = await run({
      collectionUri: 'https://pod.example/alice/outbox',
      type: 'Create',
      actor: 'https://pod.example/alice',
      to: [AS_PUBLIC],
      object: { type: 'Note', content: 'hi', to: [AS_PUBLIC] }
    });
    expect(params.collectionUri).toBe('https://pod.example/alice/outbox');
    expect(params.object.interactionPolicy.canQuote.automaticApproval).toEqual([AS_PUBLIC]);
  });

  test('adds the default to a bare post sent to the outbox, and reads nothing', async () => {
    const { params, call } = await run({
      collectionUri: 'https://pod.example/alice/outbox',
      type: 'Note',
      attributedTo: 'https://pod.example/alice',
      content: 'hi',
      to: [AS_PUBLIC]
    });
    expect(params.collectionUri).toBe('https://pod.example/alice/outbox');
    expect(params.type).toBe('Note');
    expect(params.interactionPolicy.canQuote.automaticApproval).toEqual([AS_PUBLIC]);
    expect(call).not.toHaveBeenCalled();
  });

  test('an edit that leaves the policy out keeps the stored one', async () => {
    const { params, call } = await run(
      {
        type: 'Update',
        actor: 'https://pod.example/alice',
        to: [AS_PUBLIC],
        object: { id: 'https://pod.example/alice/data/n1', type: 'Note', content: 'edited', to: [AS_PUBLIC] }
      },
      {
        id: 'https://pod.example/alice/data/n1',
        type: 'Note',
        interactionPolicy: { canQuote: { automaticApproval: [] } }
      }
    );
    expect(call).toHaveBeenCalledWith(
      'ldp.resource.get',
      expect.objectContaining({ resourceUri: 'https://pod.example/alice/data/n1' })
    );
    expect(params.object.interactionPolicy.canQuote).toEqual({ automaticApproval: [] });
  });

  test('other actions pass through', () => {
    const next = jest.fn();
    expect(QuotePolicyMiddleware({ enabled: true }).localAction(next, { name: 'activitypub.inbox.post' })).toBe(next);
    expect(QuotePolicyMiddleware({ enabled: false }).localAction(next, { name: 'activitypub.outbox.post' })).toBe(next);
  });
});
