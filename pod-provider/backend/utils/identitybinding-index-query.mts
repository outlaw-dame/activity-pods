/**
 * Bounded server-side keyset pagination for the global identity lookup index.
 * This is an index-only view. Per-WebID protected LDP is still authoritative.
 *
 * No fallback to scanning all auth accounts or per-Pod resources is permitted
 * on API reads: such behavior causes unbounded N+1 Moleculer/Jena traffic.
 */
const APODS = 'http://activitypods.org/ns/core#';
export const MAX_PAGE = 500;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u;

export interface IndexCursor {
  updatedAt: string;
  canonicalAccountId: string;
}

export interface IndexPageQueryOptions {
  cursor?: unknown;
  limit?: unknown;
}

function invalid(message: string): never {
  throw Object.assign(new Error(message), { code: 'IDENTITY_BINDING_INDEX_QUERY_INVALID' });
}

function literal(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) {
    invalid('Invalid index lookup literal');
  }
  return JSON.stringify(value);
}

export function validCursor(cursor: unknown): IndexCursor | null {
  if (cursor === null) return null;
  if (!cursor || typeof cursor !== 'object') invalid('Invalid identity index cursor');
  const { updatedAt, canonicalAccountId: account } = cursor as Record<string, unknown>;
  if (typeof updatedAt !== 'string' || !ISO.test(updatedAt) ||
      !Number.isFinite(Date.parse(updatedAt)) ||
      typeof account !== 'string') {
    invalid('Invalid identity index cursor');
  }
  let uri: URL;
  try { uri = new URL(account); } catch { invalid('Invalid canonical account cursor'); }
  // The cursor only feeds escaped string literals in the keyset FILTER, so its
  // job is to be a well-formed canonical WebID, not a policy gate. Accept every
  // WebID shape the binding writer stores (http dev hosts, `#me` fragments,
  // query-bearing IDs); otherwise the next page of a list that ends on such an
  // account fails with INVALID_CURSOR and the drain can never move past it.
  // The exact href round trip still rejects raw quotes, brackets, spaces and
  // non-canonical spellings before anything reaches SPARQL.
  if ((uri.protocol !== 'https:' && uri.protocol !== 'http:') || uri.href !== account ||
      uri.username || uri.password || account.length > 2048) {
    invalid('Invalid canonical account cursor');
  }
  return { updatedAt, canonicalAccountId: account };
}

function boundedLimit(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > MAX_PAGE + 1) {
    invalid('Out-of-range identity index page size');
  }
  return value;
}

export function buildIndexPageQuery({ cursor = null, limit = 101 }: IndexPageQueryOptions = {}): string {
  const size = boundedLimit(limit);
  const after = validCursor(cursor);
  const filter = !after ? '' :
    'FILTER(STR(?updatedAt) > ' + literal(after.updatedAt) +
    ' || (STR(?updatedAt) = ' + literal(after.updatedAt) +
    ' && STR(?canonicalAccountId) > ' + literal(after.canonicalAccountId) + '))';
  // Select ONLY the bounded page before joining optional metadata, so the
  // repository does not materialize every index record into the Node heap.
  return 'PREFIX apods: <' + APODS + '> ' +
    'SELECT ?binding ?canonicalAccountId ?webId ?activityPubActorId ?activityPubHandle ' +
      '?atprotoDid ?atprotoHandle ?atprotoSource ?atprotoManaged ?atprotoPdsUrl ' +
      '?atSigningKeyRef ?atRotationKeyRef ?status ?repoInitialized ?repoRootCid ' +
      '?repoRev ?createdAt ?updatedAt WHERE { ' +
    '{ SELECT ?binding ?canonicalAccountId ?updatedAt WHERE { ' +
      '?binding a apods:AtprotoIdentityBindingIndex ; ' +
      'apods:canonicalAccountId ?canonicalAccountId ; apods:updatedAt ?updatedAt . ' +
      filter + ' } ORDER BY STR(?updatedAt) STR(?canonicalAccountId) LIMIT ' + size + ' } ' +
    [
      'webId', 'activityPubActorId', 'activityPubHandle', 'atprotoDid',
      'atprotoHandle', 'atprotoSource', 'atprotoManaged', 'atprotoPdsUrl',
      'atSigningKeyRef', 'atRotationKeyRef', 'status', 'repoInitialized',
      'repoRootCid', 'repoRev', 'createdAt'
    ].map(key => 'OPTIONAL { ?binding apods:' + key + ' ?' + key + ' . }').join(' ') +
    ' } ORDER BY STR(?updatedAt) STR(?canonicalAccountId)';
}
