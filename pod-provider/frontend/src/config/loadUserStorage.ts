import urlJoin from 'url-join';
import jsonld from 'jsonld';
import type { JsonLdNode } from 'jsonld';
import { fetchUtils } from 'react-admin';
import type { Configuration, Container, FetchFn, Plugin, TypeRegistration } from '@semapps/semantic-data-provider';
import { getLocalContext } from './localContexts';
import type { JsonLdContextDocument } from './localContexts';

/*
 * One data provider plugin that does the work of SemApps' configureUserStorage,
 * fetchDataRegistry and fetchTypeIndexes, plus the ontology lookup the data
 * provider runs after its plugins.
 *
 * SemApps runs those steps one after another, and each one fetches the WebID
 * again, so signing in cost about ten round trips in a row (each of them twice,
 * with its CORS preflight), plus two fetches per data registration to the
 * public shape repository. Here the WebID is fetched once, the data registry,
 * the type indexes and the JSON-LD contexts are loaded at the same time, and
 * the public shape trees are kept in localStorage for a day.
 *
 * The resulting config is the same as the three SemApps plugins produce.
 */

const SHAPE_CACHE_KEY = 'apods.shapeTreeCache.v1';
const SHAPE_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const SHAPE_CACHE_MAX_ENTRIES = 200;

/** What a shape tree tells us about its container. */
export interface ShapeTreeDescription {
  label?: Record<string, string>;
  labelPredicate?: string;
  binaryResources: boolean;
  types?: string[];
}

/** The shape trees kept in localStorage, by URI, with the time each was read. */
type ShapeCache = Record<string, { at: number; value: ShapeTreeDescription }>;

type ShapeTreeRequests = Map<string, Promise<ShapeTreeDescription>>;

const SHAPE_TREE_CONTEXT = {
  st: 'http://www.w3.org/ns/shapetrees#',
  skos: 'http://www.w3.org/2004/02/skos/core#',
  expectsType: { '@id': 'st:expectsType', '@type': '@id' },
  shape: { '@id': 'st:shape', '@type': '@id' },
  describesInstance: { '@id': 'st:describesInstance', '@type': '@id' },
  label: { '@id': 'skos:prefLabel', '@container': '@language' }
};

export const arrayOf = <T>(value: T | T[] | null | undefined): T[] => {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
};

const isURI = (value: unknown): value is string =>
  typeof value === 'string' && (value.startsWith('http') || value.startsWith('urn:'));

export const decodeTokenWebId = (token: string): string | undefined => {
  try {
    const [, part] = token.split('.');
    const base64 = part.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
    const json = decodeURIComponent(
      Array.from(atob(padded), c => `%${c.charCodeAt(0).toString(16).padStart(2, '0')}`).join('')
    );
    const payload = JSON.parse(json);
    return payload.webId || payload.webid; // Backend tokens use webId, Solid-OIDC tokens use webid
  } catch (e) {
    return undefined;
  }
};

// Same output as change-case's capitalCase(value, { separateNumbers: true }) for container labels.
export const capitalCase = (value: unknown): string =>
  String(value || '')
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .replace(/([A-Z])([A-Z][a-z])/g, '$1 $2')
    .replace(/([A-Za-z])([0-9])/g, '$1 $2')
    .replace(/([0-9])([A-Za-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map(word => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
    .join(' ');

const expandTypes = async (types: string[], context: unknown): Promise<string[]> => {
  if (types.every(isURI)) return types;
  const result = await jsonld.expand({ '@context': context, '@type': types });
  const expandedTypes = arrayOf<unknown>(result[0]['@type']);
  if (!expandedTypes.every(isURI)) {
    throw new Error(`Could not expand all types (${expandedTypes.join(', ')}).`);
  }
  return expandedTypes as string[];
};

const readShapeCache = (): ShapeCache => {
  try {
    const raw = window.localStorage.getItem(SHAPE_CACHE_KEY);
    const parsed = raw ? JSON.parse(raw) : {};
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch (e) {
    return {};
  }
};

const writeShapeCache = (cache: ShapeCache) => {
  try {
    const entries = Object.entries(cache)
      .sort(([, a], [, b]) => b.at - a.at)
      .slice(0, SHAPE_CACHE_MAX_ENTRIES);
    window.localStorage.setItem(SHAPE_CACHE_KEY, JSON.stringify(Object.fromEntries(entries)));
  } catch (e) {
    // Storage full or unavailable: the cache is only a speed-up.
  }
};

// JSON-LD from another server: its shape depends on the document.
const fetchPublicJson = async (url: string): Promise<any> => {
  const { json } = await fetchUtils.fetchJson(url, { headers: new Headers({ Accept: 'application/ld+json' }) });
  return json;
};

/*
 * What a shape tree tells us about its container. Shape trees live on a public
 * shape repository and rarely change, so the answer is cached for a day.
 */
export const describeShapeTree = async (
  shapeTreeUri: string,
  { now = Date.now(), inflight = new Map() }: { now?: number; inflight?: ShapeTreeRequests } = {}
): Promise<ShapeTreeDescription> => {
  const cache = readShapeCache();
  const cached = cache[shapeTreeUri];
  if (cached && cached.value && now - cached.at < SHAPE_CACHE_TTL_MS) return cached.value;

  if (!inflight.has(shapeTreeUri)) {
    inflight.set(
      shapeTreeUri,
      (async () => {
        const shapeTree = await jsonld.compact(await fetchPublicJson(shapeTreeUri), SHAPE_TREE_CONTEXT);
        const value: ShapeTreeDescription = {
          label: shapeTree.label,
          labelPredicate: shapeTree.describesInstance,
          binaryResources: shapeTree.expectsType === 'st:NonRDFResource'
        };
        if (shapeTree.shape) {
          const shape = await fetchPublicJson(shapeTree.shape);
          value.types = shape?.[0]?.['http://www.w3.org/ns/shacl#targetClass']?.map(
            (node: JsonLdNode | undefined) => node?.['@id']
          );
        }
        writeShapeCache({ ...readShapeCache(), [shapeTreeUri]: { at: now, value } });
        return value;
      })()
    );
  }
  // Set just above when it was missing.
  return inflight.get(shapeTreeUri)!;
};

interface RegistryContext {
  httpClient: FetchFn;
  baseUrl: string;
  inflight: ShapeTreeRequests;
}

const getContainerFromDataRegistration = async (
  dataRegistrationUri: string,
  { httpClient, baseUrl, inflight }: RegistryContext
): Promise<Container> => {
  const { json: dataRegistration } = await httpClient(dataRegistrationUri, {
    headers: new Headers({
      Accept: 'application/ld+json',
      Prefer: 'return=representation; include="http://www.w3.org/ns/ldp#PreferMinimalContainer"'
    })
  });
  const shapeTreeUri = dataRegistration['interop:registeredShapeTree'];
  const description = await describeShapeTree(shapeTreeUri, { inflight });
  const container: Container = {
    path: dataRegistration.id.replace(baseUrl, ''),
    shapeTreeUri,
    label: description.label,
    labelPredicate: description.labelPredicate,
    binaryResources: description.binaryResources
  };
  if (description.types !== undefined) container.types = description.types;
  return container;
};

const loadDataRegistryContainers = async (user: JsonLdNode, context: RegistryContext): Promise<Container[]> => {
  if (!user['interop:hasRegistrySet']) return [];
  const { json: registrySet } = await context.httpClient(user['interop:hasRegistrySet']);
  const { json: dataRegistry } = await context.httpClient(registrySet['interop:hasDataRegistry']);
  if (!dataRegistry['interop:hasDataRegistration']) return [];
  const results = await Promise.all(
    arrayOf<string>(dataRegistry['interop:hasDataRegistration']).map(uri =>
      getContainerFromDataRegistration(uri, context)
    )
  );
  return results.flat();
};

const loadTypeRegistrations = async (
  user: JsonLdNode,
  httpClient: FetchFn
): Promise<{ public: TypeRegistration[]; private: TypeRegistration[] }> => {
  const loadPublic = async (): Promise<TypeRegistration[]> => {
    if (!user['solid:publicTypeIndex']) return [];
    const { json: publicTypeIndex } = await httpClient(user['solid:publicTypeIndex']);
    return publicTypeIndex ? arrayOf(publicTypeIndex['solid:hasTypeRegistration']) : [];
  };
  const loadPrivate = async (): Promise<TypeRegistration[]> => {
    if (!user['pim:preferencesFile']) return [];
    const { json: preferencesFile } = await httpClient(user['pim:preferencesFile']);
    if (!preferencesFile?.['solid:privateTypeIndex']) return [];
    const { json: privateTypeIndex } = await httpClient(preferencesFile['solid:privateTypeIndex']);
    return arrayOf(privateTypeIndex['solid:hasTypeRegistration']);
  };
  const [publicRegistrations, privateRegistrations] = await Promise.all([loadPublic(), loadPrivate()]);
  return { public: publicRegistrations, private: privateRegistrations };
};

const loadContext = async (contextUrl: string): Promise<JsonLdContextDocument> =>
  getLocalContext(contextUrl) || fetchPublicJson(contextUrl);

// A context's terms, whatever JSON it holds: Object.entries reads any value but null and undefined.
const ontologiesFromContextJson = (contextJson: unknown): Record<string, string> => {
  const ontologies: Record<string, string> = {};
  for (const [key, value] of Object.entries((contextJson || {}) as object)) {
    if (typeof value === 'string' && value.startsWith('http')) ontologies[key] = value;
  }
  return ontologies;
};

// Same result as the data provider's own lookup, with the context documents fetched at the same time.
export const loadOntologies = async (
  jsonContext: string | string[] | Record<string, unknown>
): Promise<Record<string, string>> => {
  if (Array.isArray(jsonContext)) {
    const parts = await Promise.all(
      jsonContext.map(async contextUrl => ontologiesFromContextJson((await loadContext(contextUrl))['@context']))
    );
    return Object.assign({}, ...parts);
  }
  if (typeof jsonContext === 'string') return ontologiesFromContextJson((await loadContext(jsonContext))['@context']);
  return ontologiesFromContextJson(jsonContext);
};

const loadUserStorage = (): Plugin => ({
  transformConfig: async (config: Configuration): Promise<Configuration> => {
    const token = window.localStorage.getItem('token');
    const webId = token && decodeTokenWebId(token);

    // The contexts don't depend on the user, so start them first.
    const ontologiesPromise =
      !config.ontologies && config.jsonContext ? loadOntologies(config.jsonContext) : Promise.resolve(undefined);
    // Avoid an unhandled rejection if the WebID fetch fails first.
    ontologiesPromise.catch(() => {});

    let newConfig = { ...config };

    if (webId) {
      const { json: user } = await config.httpClient(webId);
      if (user) {
        const baseUrl = user['pim:storage'] || urlJoin(webId, 'data');
        // The httpClient reads this same object, so later calls know the Pod's server.
        newConfig.dataServers[webId] = {
          pod: true,
          default: true,
          authServer: true,
          baseUrl,
          sparqlEndpoint: user.endpoints?.['void:sparqlEndpoint'] || urlJoin(webId, 'sparql'),
          proxyUrl: user.endpoints?.proxyUrl,
          containers: []
        };
        if (!newConfig.jsonContext) {
          newConfig.jsonContext = [
            'https://www.w3.org/ns/activitystreams',
            urlJoin(new URL(webId).origin, '/.well-known/context.jsonld')
          ];
        }

        const inflight: ShapeTreeRequests = new Map();
        const [registryContainers, typeRegistrations] = await Promise.all([
          loadDataRegistryContainers(user, { httpClient: config.httpClient, baseUrl, inflight }),
          loadTypeRegistrations(user, config.httpClient)
        ]);

        const { containers } = newConfig.dataServers[webId];
        containers.push(...registryContainers);

        const typeContainers = await Promise.all(
          (['public', 'private'] as const).flatMap(mode =>
            typeRegistrations[mode].map(async typeRegistration => {
              const types = arrayOf(typeRegistration['solid:forClass']);
              return {
                label: { en: capitalCase(types[0].split(':')[1]) },
                path: typeRegistration['solid:instanceContainer'].replace(baseUrl, ''),
                types: await expandTypes(types, user['@context']),
                private: mode === 'private'
              };
            })
          )
        );
        for (const container of typeContainers) {
          const index = containers.findIndex(c => c.path === container.path);
          // A container already known from the data registry keeps its own values.
          if (index !== -1) containers[index] = { ...container, ...containers[index] };
          else containers.push(container);
        }
      }
    }

    if (!newConfig.ontologies) {
      const ontologies = await ontologiesPromise;
      if (ontologies) newConfig = { ...newConfig, ontologies };
      else if (newConfig.jsonContext)
        newConfig = { ...newConfig, ontologies: await loadOntologies(newConfig.jsonContext) };
    }

    return newConfig;
  }
});

export default loadUserStorage;
