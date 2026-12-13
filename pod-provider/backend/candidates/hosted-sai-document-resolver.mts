import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const fetch = require('node-fetch') as (url: string, options: Record<string, unknown>) => Promise<{
  status: number; headers: { get(name: string): string | null }; text(): Promise<string>; body?: { destroy(): void };
}>;
const { clientFetchOptions } = require('../config/oidc-client-network-policy.js') as {
  clientFetchOptions: (uri: string) => Record<string, unknown>;
};
const jsonld = createRequire(require.resolve('@semapps/jsonld'))('jsonld') as {
  expand(document: unknown, options: Record<string, unknown>): Promise<unknown>;
};
const { normalizeHostedManifest } = require('./hosted-sai-manifest.js') as {
  normalizeHostedManifest(input: unknown, scope: { appUri: string; returnUri: string }): { manifest: unknown };
};

const I = 'http://www.w3.org/ns/solid/interop#';
const A = 'http://activitypods.org/ns/core#';
const ACL = 'http://www.w3.org/ns/auth/acl#';
const ST = 'http://www.w3.org/ns/shapetrees#';
const SH = 'http://www.w3.org/ns/shacl#';
const OIDC = 'https://www.w3.org/ns/solid/oidc-context.jsonld';
type Row = Record<string, unknown>;
type Mode = 'application' | 'oidc';
type ReadDocument = (uri: string, mode: Mode, signal: AbortSignal) => Promise<string>;
interface ResolverOptions {
  appUri: string;
  returnUri: string;
  allowedShapeOrigins: readonly string[];
  allowedSpecialRights: readonly string[];
  trustedContexts: Record<string, unknown>;
  /** Provider-pinned compatibility aliases for exact shape document URIs.
   * Never inferred from remote content or accepted for an application/Need. */
  shapeSubjectAliases?: Readonly<Record<string, string>>;
}

// The ActivityPods Shape Repository serializes these two Profile documents
// with the root-level RDF subject /Profile. Bind the exception to exact
// configured document URLs, separately from application identities.
export const activityPodsProfileShapeSubjectAliases = Object.freeze({
  'https://shapes.activitypods.org/shapetrees/as/Profile': 'https://shapes.activitypods.org/Profile',
  'https://shapes.activitypods.org/shapes/as/Profile': 'https://shapes.activitypods.org/Profile',
});
function refuse(): never {
  throw Object.assign(new Error('Hosted SAI document resolution refused'), {
    code: 'ENROLLMENT_REQUIREMENTS_INVALID', retryable: false
  });
}
function object(v: unknown): Row {
  if (!v || typeof v !== 'object' || Array.isArray(v) || Object.getPrototypeOf(v) !== Object.prototype) refuse();
  return v as Row;
}
function uri(v: unknown, fragment = false): string {
  if (typeof v !== 'string' || v.length > 2048 || /[\s<>"{}|^\\]/u.test(v)) refuse();
  let u: URL;
  try { u = new URL(v); } catch { refuse(); }
  if (u.protocol !== 'https:' || u.href !== v || u.username || u.password || (!fragment && u.hash) ||
      /%(?:2f|5c|25|2e)/iu.test(u.pathname)) refuse();
  return v;
}
// JSON.parse accepts duplicate member names (last wins). Reject ambiguity
// before interpreting either OIDC metadata or RDF permission semantics.
// JSON.parse validates grammar first; the scanner only tracks decoded keys
// within their own object, including escaped spellings of the same key.
function rejectDuplicateMembers(text: string): void {
  const stack: (Set<string> | null)[] = [];
  const tokens = /"(?:[^"\\]|\\.)*"|[{}[\]]/gu;
  for (const match of text.matchAll(tokens)) {
    const token = match[0];
    if (token === '{') stack.push(new Set());
    else if (token === '[') stack.push(null);
    else if (token === '}' || token === ']') stack.pop();
    else {
      let next = match.index! + token.length;
      while (next < text.length && /[ \t\r\n]/u.test(text[next]!)) next++;
      if (text[next] === ':') {
        const keys = stack[stack.length - 1];
        const key = JSON.parse(token) as string;
        if (!keys || keys.has(key)) refuse();
        keys.add(key);
      }
    }
  }
}
function parseBounded(text: string): unknown {
  if (typeof text !== 'string' || Buffer.byteLength(text) > 65536) refuse();
  const root: unknown = JSON.parse(text);
  rejectDuplicateMembers(text);
  let count = 0;
  const visit = (value: unknown, depth: number) => {
    if (++count > 4096 || depth > 16) refuse();
    if (value && typeof value === 'object') {
      if (Array.isArray(value)) {
        if (value.length > 256) refuse();
        for (const x of value) visit(x, depth + 1);
      } else for (const [k, v] of Object.entries(object(value))) {
        if (k.length > 2048 || ['__proto__', 'constructor', 'prototype', '@import', '@reverse'].includes(k)) refuse();
        visit(v, depth + 1);
      }
    }
  };
  visit(root, 0);
  return root;
}
function values(row: Row, key: string): unknown[] {
  const v = row[key];
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > 128) refuse();
  return v;
}
function idValue(v: unknown): string {
  const o = object(v);
  if (typeof o['@id'] !== 'string' || Object.keys(o).some(k => k !== '@id')) refuse();
  return o['@id'];
}
function enumValue(v: unknown, ns: string, prefix: string): string {
  const o = object(v);
  if (Object.keys(o).length !== 1) refuse();
  const raw = o['@id'] ?? o['@value'];
  if (typeof raw !== 'string') refuse();
  if (raw.startsWith(ns)) return prefix + raw.slice(ns.length);
  if (raw.startsWith(prefix)) return raw;
  refuse();
}
function one<T>(items: T[]): T {
  if (items.length !== 1) refuse();
  return items[0]!;
}
function ids(row: Row, key: string): string[] { return values(row, key).map(idValue); }
function enums(row: Row, key: string, ns: string, prefix: string): string[] {
  return values(row, key).map(v => enumValue(v, ns, prefix));
}
function optionalEnum(row: Row, key: string, expected: string): void {
  const list = enums(row, I + key, I, 'interop:');
  if (list.length && one(list) !== expected) refuse();
}
function requireType(row: Row, type: string): void {
  if (!Array.isArray(row['@type']) || !row['@type'].includes(type)) refuse();
}
function supported(row: Row, allowed: string[]): void {
  if (Object.keys(row).some(k => (k.startsWith(I) || k.startsWith(A)) && !allowed.includes(k))) refuse();
}
async function readHttps(address: string, mode: Mode, signal: AbortSignal): Promise<string> {
  const response = await fetch(address, {
    ...clientFetchOptions(address), signal,
    headers: { Accept: 'application/ld+json', ...(mode === 'oidc' ? { JsonLdContext: OIDC } : {}) }
  });
  try {
    if (response.status !== 200 ||
        !/^application\/(?:ld\+json|json)(?:\s*;|\s*$)/iu.test(response.headers.get('content-type') || '')) refuse();
    return await response.text();
  } finally { response.body?.destroy(); }
}

/** Provider-local resolver candidate. Native personal-access All-scope
 * projection only. No public route, remote context discovery or mutation.
 */
export function createHostedRequirementsResolver(options: ResolverOptions) {
  return makeResolver(options, readHttps);
}

// In-process dependency seam for fixture transport; runtime factory above
// always uses the existing DNS/socket-guarded fetch.
export function makeResolver(options: ResolverOptions, read: ReadDocument) {
  const app = uri(options.appUri), callback = uri(options.returnUri);
  const origin = new URL(app).origin;
  if (new URL(callback).origin !== origin || options.allowedShapeOrigins.length > 16 ||
      options.allowedSpecialRights.length > 128) refuse();
  const shapeOrigins = new Set(options.allowedShapeOrigins.map(v => {
    if (new URL(uri(v + '/')).origin !== v) refuse();
    return v;
  }));
  const aliases = new Map<string, string>();
  const aliasEntries = Object.entries(options.shapeSubjectAliases ?? {});
  if (aliasEntries.length > 16) refuse();
  for (const [rawDocument, rawSubject] of aliasEntries) {
    const document = uri(rawDocument, true), subject = uri(rawSubject, true);
    const documentOrigin = new URL(document).origin;
    if (!shapeOrigins.has(documentOrigin) || new URL(subject).origin !== documentOrigin ||
        document === subject || new URL(document).search || new URL(subject).search) refuse();
    aliases.set(document, subject);
  }
  const allowedRights = new Set(options.allowedSpecialRights);
  const contexts = structuredClone(options.trustedContexts);
  if (Object.keys(contexts).length > 32) refuse();
  const documentLoader = async (address: string) => {
    if (!Object.hasOwn(contexts, address)) refuse();
    return { contextUrl: null, documentUrl: address, document: structuredClone(contexts[address]) };
  };
  return async (appUri: string) => {
    if (appUri !== app) refuse();
    const signal = AbortSignal.timeout(22000);
    const cached = new Map<string, unknown>();
    let total = 0;
    async function document(address: string, mode: Mode): Promise<unknown> {
      const u = new URL(uri(address, true)); u.hash = '';
      const key = mode + ' ' + u.href;
      if (cached.has(key)) return cached.get(key);
      signal.throwIfAborted();
      if (cached.size >= 32) refuse();
      const text = await read(u.href, mode, signal);
      signal.throwIfAborted();
      total += Buffer.byteLength(text);
      if (total > 524288) refuse();
      const parsed = parseBounded(text);
      const result = mode === 'oidc' ? parsed : await jsonld.expand(parsed, { base: u.href, documentLoader });
      signal.throwIfAborted();
      cached.set(key, result);
      return result;
    }
    async function subjectRows(address: string, allowedOrigins: Set<string>): Promise<Row[]> {
      if (!allowedOrigins.has(new URL(uri(address, true)).origin)) refuse();
      const graph = await document(address, 'application');
      if (!Array.isArray(graph) || graph.length > 128) refuse();
      return graph.map(object).filter(row => row['@id'] === address);
    }
    async function node(address: string, allowedOrigins: Set<string>) {
      return one(await subjectRows(address, allowedOrigins));
    }
    // RDF shape repositories may serialize one subject as several node
    // fragments (e.g. one sh:property per fragment). This resolver only
    // consumes the target-class assertion, not arbitrary SHACL execution.
    // Require exactly one targetClass assertion across all fragments; keep
    // strict single-node semantics for application, Need and group documents.
    async function shapeAssertion(address: string, predicate: string): Promise<string> {
      const rows = await subjectRows(address, shapeOrigins);
      const alias = aliases.get(address);
      if (!alias) {
        if (!rows.length) refuse();
        return one(rows.flatMap(row => ids(row, predicate)));
      }
      // Do not fetch the alias or treat it as a new document URI. Only
      // inspect the response of the exact configured document, with the
      // same bounded parser and origin guard. Conflicting representations
      // are refused rather than guessed at.
      const graph = await document(address, 'application');
      if (!Array.isArray(graph) || graph.length > 128) refuse();
      const aliasRows = graph.map(object).filter(row => row['@id'] === alias);
      if (rows.length && aliasRows.length) refuse();
      if (rows.length) return one(rows.flatMap(row => ids(row, predicate)));
      const type = predicate === ST + 'shape' ? ST + 'ShapeTree' : SH + 'NodeShape';
      if (!aliasRows.some(row => Array.isArray(row['@type']) && row['@type'].includes(type))) refuse();
      return one(aliasRows.flatMap(row => ids(row, predicate)));
    }
    const appOrigins = new Set([origin]);
    const profile = await node(app, appOrigins);
    requireType(profile, I + 'Application');
    if (one(ids(profile, I + 'hasAuthorizationCallbackEndpoint')) !== callback) refuse();
    const metadata = object(await document(app, 'oidc'));
    const oidcContext = metadata['@context'];
    if (oidcContext !== OIDC &&
        !(Array.isArray(oidcContext) && oidcContext.length === 1 && oidcContext[0] === OIDC)) refuse();
    if (metadata.client_id !== app ||
        (metadata.token_endpoint_auth_method !== undefined && metadata.token_endpoint_auth_method !== 'none')) refuse();
    const redirectUris = Array.isArray(metadata.redirect_uris) ? metadata.redirect_uris : object(metadata.redirect_uris)['@none'];
    if (!Array.isArray(redirectUris) || redirectUris.length > 32 || !redirectUris.includes(callback)) refuse();
    const groups = [];
    for (const groupUri of ids(profile, I + 'hasAccessNeedGroup')) {
      const group = await node(groupUri, appOrigins);
      requireType(group, I + 'AccessNeedGroup');
      supported(group, [I + 'accessNecessity', I + 'accessScenario', I + 'authenticatedAs', I + 'hasAccessNeed', A + 'hasSpecialRights']);
      optionalEnum(group, 'accessScenario', 'interop:PersonalAccess');
      optionalEnum(group, 'authenticatedAs', 'interop:SocialAgent');
      const necessity = one(enums(group, I + 'accessNecessity', I, 'interop:'));
      if (!['interop:AccessRequired', 'interop:AccessOptional'].includes(necessity)) refuse();
      const rights = enums(group, A + 'hasSpecialRights', A, 'apods:');
      if (rights.some(v => !allowedRights.has(v))) refuse();
      const needs = [];
      for (const needUri of ids(group, I + 'hasAccessNeed')) {
        const need = await node(needUri, appOrigins);
        requireType(need, I + 'AccessNeed');
        supported(need, [I + 'registeredShapeTree', I + 'accessMode', I + 'accessNecessity', I + 'scopeOfAuthorization']);
        optionalEnum(need, 'accessNecessity', necessity);
        optionalEnum(need, 'scopeOfAuthorization', 'interop:All');
        const shapeTreeUri = one(ids(need, I + 'registeredShapeTree'));
        const shapeUri = await shapeAssertion(shapeTreeUri, ST + 'shape');
        const classUri = await shapeAssertion(shapeUri, SH + 'targetClass');
        needs.push({ uri: needUri, shapeTreeUri, shapeUri, classUri,
          accessModes: enums(need, I + 'accessMode', ACL, 'acl:'), scope: 'interop:All' });
      }
      groups.push({ uri: groupUri, necessity: necessity === 'interop:AccessRequired' ? 'required' : 'optional', rights, needs });
    }
    return normalizeHostedManifest({ appUri: app, clientId: app, callbackUri: callback, redirectUris, groups },
      { appUri: app, returnUri: callback }).manifest;
  };
}
