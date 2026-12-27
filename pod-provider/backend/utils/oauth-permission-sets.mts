/**
 * Turning an app's `include:<nsid>` scopes (permission sets, https://atproto.com/specs/permission) into the
 * permissions the set's published lexicon lists, as Bluesky's authorization server does when an app asks
 * (oauth-provider/src/lexicon/lexicon-manager.ts). Germ, for one, asks only for its own permission set.
 *
 * The lexicon is found as the Lexicon spec says (and @atproto/lex-resolver does): the `_lexicon.<authority>` DNS TXT
 * record names a DID, and that DID's repo holds the `com.atproto.lexicon.schema` record for the NSID. The record is
 * fetched with com.atproto.sync.getRecord and accepted only with a commit signed by the DID's #atproto key that proves
 * it. IncludeScope.toScopes keeps the set to its own namespace. A set that can't be resolved refuses the request,
 * rather than granting more or less than the person is shown. The sidecar's OAuthScopeExpander does the same.
 */
import { resolveTxt } from 'node:dns/promises';
import fetch from 'node-fetch';
import { IncludeScope } from '@atproto/oauth-scopes';
import { MST, MemoryBlockstore, def as repoDef, readCarWithRoot, verifyCommitSig } from '@atproto/repo';
import { assertSafeTarget, guardedAgent } from './oauth-http.mts';
import { resolvePlcDirectory } from './atproto-plc-directory-policy.mts';

type PermissionSet = Parameters<IncludeScope['toScopes']>[0];

export class PermissionSetError extends Error {}

/** The lexicon schema record's main definition. */
interface MainDef {
  type?: unknown;
  permissions?: unknown;
  title?: unknown;
}

export interface PermissionSetResolverOptions {
  resolveTxtRecords?: (name: string) => Promise<string[][]>;
  resolveDidDocument?: (did: string) => Promise<Record<string, unknown> | null>;
  fetchCar?: (url: string) => Promise<Uint8Array>;
  now?: () => number;
}

const NSID_RE =
  /^[a-zA-Z](?:[a-zA-Z0-9-]{0,62}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,62}[a-zA-Z0-9])?)+\.[a-zA-Z][a-zA-Z0-9]{0,62}$/u;
const PLC_RE = /^did:plc:[a-z2-7]{24}$/u;
const WEB_RE = /^did:web:[a-zA-Z0-9.-]+$/u;
const CACHE_MS = 60 * 60_000;
const CACHE_MAX = 500;
const MAX_RECORD_BYTES = 512 * 1024;
const MAX_DID_DOC_BYTES = 64 * 1024;
const TIMEOUT_MS = 10_000;
/** The most permission sets one request may name, so a request can't make us fetch without end. */
const MAX_SETS = 8;

/** The did:key of a DID document's #atproto signing key, or null. */
export function atprotoSigningKey(doc: Record<string, unknown> | null | undefined, did: string): string | null {
  const methods = Array.isArray(doc?.verificationMethod) ? (doc.verificationMethod as Record<string, unknown>[]) : [];
  const method = methods.find(m => m && (m.id === '#atproto' || m.id === `${did}#atproto`));
  const multibase = method?.publicKeyMultibase;
  return typeof multibase === 'string' && /^z[1-9A-HJ-NP-Za-km-z]+$/u.test(multibase) ? `did:key:${multibase}` : null;
}

/** A GET to a public https address, its body refused past `maxBytes`. */
async function guardedGet(url: string, accept: string, maxBytes: number): Promise<Buffer> {
  await assertSafeTarget(url);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      redirect: 'error',
      signal: controller.signal,
      agent: guardedAgent,
      headers: { accept }
    });
    if (!response.ok) throw new PermissionSetError(`${new URL(url).hostname} answered ${response.status}`);
    if (Number(response.headers.get('content-length') || 0) > maxBytes)
      throw new PermissionSetError('answer is too large');
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of response.body as AsyncIterable<Buffer>) {
      total += chunk.byteLength;
      if (total > maxBytes) throw new PermissionSetError('answer is too large');
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

async function defaultResolveDidDocument(did: string): Promise<Record<string, unknown> | null> {
  const url = PLC_RE.test(did)
    ? `${resolvePlcDirectory()}/${did}`
    : WEB_RE.test(did)
      ? `https://${did.slice('did:web:'.length)}/.well-known/did.json`
      : null;
  if (!url) return null;
  // PLC answers application/did+ld+json, so read the body as JSON whatever its type says.
  const doc: unknown = JSON.parse(
    (await guardedGet(url, 'application/did+ld+json, application/json', MAX_DID_DOC_BYTES)).toString('utf8')
  );
  return doc && typeof doc === 'object' && (doc as { id?: unknown }).id === did
    ? (doc as Record<string, unknown>)
    : null;
}

async function defaultFetchCar(url: string): Promise<Uint8Array> {
  return new Uint8Array(await guardedGet(url, 'application/vnd.ipld.car', MAX_RECORD_BYTES));
}

export class PermissionSetResolver {
  private readonly cache = new Map<string, { def: MainDef; until: number }>();
  private readonly now: () => number;
  private readonly options: PermissionSetResolverOptions;

  public constructor(options: PermissionSetResolverOptions = {}) {
    this.options = options;
    this.now = options.now ?? Date.now;
  }

  /** Whether any scope is a permission set. */
  public static includes(scopes: readonly string[]): boolean {
    return scopes.some(scope => scope === 'include' || /^include[:?]/u.test(scope));
  }

  /** The scopes with each permission set replaced by the permissions it lists. */
  public async expand(scopes: readonly string[]): Promise<string[]> {
    const sets = scopes.filter(scope => PermissionSetResolver.includes([scope]));
    if (new Set(sets).size > MAX_SETS)
      throw new PermissionSetError(`at most ${MAX_SETS} permission sets can be requested`);
    const out: string[] = [];
    for (const scope of scopes) {
      if (!PermissionSetResolver.includes([scope])) {
        out.push(scope);
        continue;
      }
      const include = IncludeScope.fromString(scope);
      if (!include) throw new PermissionSetError(`invalid permission set scope "${scope}"`);
      const main = await this.mainDef(include.nsid);
      out.push(...include.toScopes(main as unknown as PermissionSet));
    }
    return [...new Set(out)];
  }

  private async mainDef(nsid: string): Promise<MainDef> {
    const cached = this.cache.get(nsid);
    let main = cached && cached.until > this.now() ? cached.def : undefined;
    if (!main) {
      main = await this.resolve(nsid);
      if (this.cache.size >= CACHE_MAX) this.cache.clear();
      this.cache.set(nsid, { def: main, until: this.now() + CACHE_MS });
    }
    if (main.type !== 'permission-set') throw new PermissionSetError(`lexicon ${nsid} is not a permission set`);
    return main;
  }

  private async resolve(nsid: string): Promise<MainDef> {
    if (!NSID_RE.test(nsid)) throw new PermissionSetError(`invalid NSID ${nsid}`);
    const authority = nsid.split('.').slice(0, -1).reverse().join('.').toLowerCase();
    const txt = await (this.options.resolveTxtRecords ?? resolveTxt)(`_lexicon.${authority}`).catch(
      () => [] as string[][]
    );
    const dids = txt.map(chunks => chunks.join('')).filter(line => line.startsWith('did='));
    if (dids.length !== 1) throw new PermissionSetError(`no single lexicon DID published for ${authority}`);
    const did = dids[0]!.slice(4);
    if (!PLC_RE.test(did) && !WEB_RE.test(did)) throw new PermissionSetError(`invalid lexicon DID for ${authority}`);

    const doc = await (this.options.resolveDidDocument ?? defaultResolveDidDocument)(did).catch(() => null);
    const key = atprotoSigningKey(doc, did);
    const services = Array.isArray(doc?.service) ? (doc.service as Record<string, unknown>[]) : [];
    const pds = services.find(s => s && (s.id === '#atproto_pds' || s.id === `${did}#atproto_pds`));
    let base: URL | null = null;
    try {
      base = typeof pds?.serviceEndpoint === 'string' ? new URL(pds.serviceEndpoint) : null;
    } catch {
      base = null;
    }
    if (!key || !base || base.protocol !== 'https:') throw new PermissionSetError(`no repo or key for ${did}`);

    const url = new URL('/xrpc/com.atproto.sync.getRecord', base);
    url.searchParams.set('did', did);
    url.searchParams.set('collection', 'com.atproto.lexicon.schema');
    url.searchParams.set('rkey', nsid);
    const bytes = await (this.options.fetchCar ?? defaultFetchCar)(url.toString());

    // As @atproto/lex-resolver verifyRecordProof: a commit by the DID, signed by its key, whose tree holds the record.
    let record: { id?: unknown; defs?: { main?: MainDef } };
    try {
      const { root, blocks } = await readCarWithRoot(bytes);
      const store = new MemoryBlockstore(blocks);
      const commit = await store.readObj(root, repoDef.commit);
      if (commit.did !== did) throw new PermissionSetError(`lexicon ${nsid} proof is for another repo`);
      if (!(await verifyCommitSig(commit, key)))
        throw new PermissionSetError(`lexicon ${nsid} proof is not signed by ${did}`);
      const cid = await MST.load(store, commit.data).get(`com.atproto.lexicon.schema/${nsid}`);
      if (!cid) throw new PermissionSetError(`lexicon ${nsid} is not in its proof`);
      record = (await store.readRecord(cid)) as typeof record;
    } catch (error) {
      if (error instanceof PermissionSetError) throw error;
      throw new PermissionSetError(`lexicon ${nsid} proof could not be read`);
    }
    if (record.id !== nsid || !record.defs?.main)
      throw new PermissionSetError(`lexicon ${nsid} has no main definition`);
    return record.defs.main;
  }
}
