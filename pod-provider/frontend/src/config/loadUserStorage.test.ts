// jest.mock() factories may only use names that start with "mock", so they get the jest object as mockJest.
import { describe, it, expect, jest, jest as mockJest, beforeEach } from '@jest/globals';
import type { Mock } from 'jest-mock';
import { fetchUtils } from 'react-admin';
import jsonld from 'jsonld';
import { configureUserStorage, fetchDataRegistry, fetchTypeIndexes } from '@semapps/semantic-data-provider';
import type { Configuration, FetchFn } from '@semapps/semantic-data-provider';
import loadUserStorage, { capitalCase, decodeTokenWebId, loadOntologies } from './loadUserStorage';

jest.mock('react-admin', () => ({ fetchUtils: { fetchJson: mockJest.fn() } }));
// change-case ships as ESM only. The fixture's labels are single words, which any capitalisation handles alike.
jest.mock('change-case', () => ({
  capitalCase: (value: string) => value.charAt(0).toUpperCase() + value.slice(1).toLowerCase()
}));
jest.mock('jsonld', () => ({ compact: mockJest.fn(), expand: mockJest.fn() }));

// The modules mocked above, as these tests drive them.
const fetchJson = fetchUtils.fetchJson as unknown as Mock<Promise<{ json: unknown }>, [string]>;
const jsonldMock = jsonld as unknown as {
  compact: Mock<Promise<unknown>, [unknown, unknown]>;
  expand: Mock<Promise<unknown>, [{ '@type': string[] }]>;
};

// The app's Jest setup resets mocks before each test, so the implementations are set here.
const mockJsonld = () => {
  jsonldMock.compact.mockImplementation(async doc => doc);
  jsonldMock.expand.mockImplementation(async ({ '@type': types }) => [
    {
      '@type': types.map(type =>
        type.startsWith('http') ? type : `https://www.w3.org/ns/activitystreams#${type.split(':')[1]}`
      )
    }
  ]);
};

const BASE = 'https://pod.example';
const WEBID = `${BASE}/alice`;
const DATA = `${WEBID}/data`;

const base64url = (value: unknown) =>
  btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const TOKEN = `${base64url({ alg: 'none' })}.${base64url({ webId: WEBID })}.sig`;

const podDocs: Record<string, unknown> = {
  [WEBID]: {
    '@context': ['https://www.w3.org/ns/activitystreams', `${BASE}/.well-known/context.jsonld`],
    id: WEBID,
    'pim:storage': DATA,
    endpoints: { 'void:sparqlEndpoint': `${WEBID}/sparql`, proxyUrl: `${WEBID}/proxy` },
    'interop:hasRegistrySet': `${DATA}/registry-set`,
    'solid:publicTypeIndex': `${DATA}/public-type-index`,
    'pim:preferencesFile': `${DATA}/preferences`
  },
  [`${DATA}/registry-set`]: { 'interop:hasDataRegistry': `${DATA}/data-registry` },
  [`${DATA}/data-registry`]: {
    'interop:hasDataRegistration': [`${DATA}/as/note`, `${DATA}/semapps/file`]
  },
  [`${DATA}/as/note`]: { id: `${DATA}/as/note`, 'interop:registeredShapeTree': 'https://shapes.example/tree/note' },
  [`${DATA}/semapps/file`]: {
    id: `${DATA}/semapps/file`,
    'interop:registeredShapeTree': 'https://shapes.example/tree/file'
  },
  [`${DATA}/public-type-index`]: {
    'solid:hasTypeRegistration': [
      { 'solid:forClass': 'as:Note', 'solid:instanceContainer': `${DATA}/as/note` },
      { 'solid:forClass': 'as:Event', 'solid:instanceContainer': `${DATA}/as/event` }
    ]
  },
  [`${DATA}/preferences`]: { 'solid:privateTypeIndex': `${DATA}/private-type-index` },
  [`${DATA}/private-type-index`]: {
    'solid:hasTypeRegistration': { 'solid:forClass': 'as:Article', 'solid:instanceContainer': `${DATA}/as/article` }
  }
};

const publicDocs: Record<string, unknown> = {
  'https://shapes.example/tree/note': {
    label: { en: 'Notes' },
    describesInstance: 'as:name',
    expectsType: 'st:ShapeTreeContainer',
    shape: 'https://shapes.example/shape/note'
  },
  'https://shapes.example/shape/note': [
    { 'http://www.w3.org/ns/shacl#targetClass': [{ '@id': 'https://www.w3.org/ns/activitystreams#Note' }] }
  ],
  'https://shapes.example/tree/file': { label: { en: 'Files' }, expectsType: 'st:NonRDFResource' },
  [`${BASE}/.well-known/context.jsonld`]: {
    '@context': { as: 'https://override.example/as#', pim: 'http://www.w3.org/ns/pim/space#' }
  }
};

const delay = () =>
  new Promise(resolve => {
    setTimeout(resolve, 5);
  });

interface Tracker {
  calls: string[];
  inFlight: number;
  maxInFlight: number;
  run: (url: string, docs: Record<string, unknown>) => Promise<{ json: unknown }>;
}

const makeTracker = () => {
  const tracker = { calls: [] as string[], inFlight: 0, maxInFlight: 0 } as Tracker;
  tracker.run = async (url, docs) => {
    tracker.calls.push(url);
    tracker.inFlight += 1;
    tracker.maxInFlight = Math.max(tracker.maxInFlight, tracker.inFlight);
    await delay();
    tracker.inFlight -= 1;
    if (!(url in docs)) throw new Error(`Unexpected fetch ${url}`);
    return { json: JSON.parse(JSON.stringify(docs[url])) };
  };
  return tracker;
};

// Only the settings the plugins read; the fake httpClient answers with the JSON alone.
const makeConfig = (tracker: Tracker) =>
  ({
    dataServers: { podProvider: { authServer: true, baseUrl: BASE } },
    jsonContext: ['https://www.w3.org/ns/activitystreams', `${BASE}/.well-known/context.jsonld`],
    httpClient: (url: string) => tracker.run(url, podDocs)
  }) as unknown as Configuration;

const runSemappsPlugins = async (config: Configuration) => {
  let result = config;
  for (const plugin of [configureUserStorage(), fetchDataRegistry(), fetchTypeIndexes()]) {
    // eslint-disable-next-line no-await-in-loop -- SemApps runs its plugins one after another
    result = await plugin.transformConfig(result);
  }
  return result;
};

describe('loadUserStorage', () => {
  let publicTracker: Tracker;

  beforeEach(() => {
    window.localStorage.clear();
    window.localStorage.setItem('token', TOKEN);
    mockJsonld();
    publicTracker = makeTracker();
    fetchJson.mockImplementation(url => publicTracker.run(url, publicDocs));
  });

  it('builds the same containers as the SemApps plugins it replaces', async () => {
    const expected = await runSemappsPlugins(makeConfig(makeTracker()));
    window.localStorage.removeItem('apods.shapeTreeCache.v1');

    const actual = await loadUserStorage().transformConfig(makeConfig(makeTracker()));

    expect(actual.dataServers).toEqual(expected.dataServers);
    expect(actual.dataServers[WEBID].containers.map(c => c.path)).toEqual([
      '/as/note',
      '/semapps/file',
      '/as/event',
      '/as/article'
    ]);
  });

  it('fetches the WebID once and loads the registry and type indexes at the same time', async () => {
    const tracker = makeTracker();
    await loadUserStorage().transformConfig(makeConfig(tracker));

    expect(tracker.calls.filter(url => url === WEBID)).toHaveLength(1);
    expect(tracker.maxInFlight).toBeGreaterThanOrEqual(3);
  });

  it('loads the ontologies with the data, in order, later contexts winning', async () => {
    const config = await loadUserStorage().transformConfig(makeConfig(makeTracker()));
    expect(config.ontologies).toEqual({
      xsd: 'http://www.w3.org/2001/XMLSchema#',
      as: 'https://override.example/as#',
      bl: 'https://purl.archive.org/socialweb/blocked#',
      ldp: 'http://www.w3.org/ns/ldp#',
      vcard: 'http://www.w3.org/2006/vcard/ns#',
      pim: 'http://www.w3.org/ns/pim/space#'
    });
  });

  it('reuses cached shape trees on the next sign-in', async () => {
    await loadUserStorage().transformConfig(makeConfig(makeTracker()));
    const shapeFetches = publicTracker.calls.filter(url => url.startsWith('https://shapes.example')).length;
    expect(shapeFetches).toBe(3);

    publicTracker.calls = [];
    const config = await loadUserStorage().transformConfig(makeConfig(makeTracker()));
    expect(publicTracker.calls.filter(url => url.startsWith('https://shapes.example'))).toEqual([]);
    expect(config.dataServers[WEBID].containers[0].types).toEqual(['https://www.w3.org/ns/activitystreams#Note']);
  });

  it('refetches shape trees once the cached copy is a day old', async () => {
    window.localStorage.setItem(
      'apods.shapeTreeCache.v1',
      JSON.stringify({
        'https://shapes.example/tree/note': { at: Date.now() - 25 * 60 * 60 * 1000, value: { label: { en: 'Old' } } }
      })
    );
    const config = await loadUserStorage().transformConfig(makeConfig(makeTracker()));
    expect(config.dataServers[WEBID].containers[0].label).toEqual({ en: 'Notes' });
  });

  it('ignores a corrupt shape cache', async () => {
    window.localStorage.setItem('apods.shapeTreeCache.v1', '{not json');
    const config = await loadUserStorage().transformConfig(makeConfig(makeTracker()));
    expect(config.dataServers[WEBID].containers).toHaveLength(4);
  });

  it('only loads the ontologies when nobody is signed in', async () => {
    window.localStorage.removeItem('token');
    const tracker = makeTracker();
    const config = await loadUserStorage().transformConfig(makeConfig(tracker));
    expect(tracker.calls).toEqual([]);
    expect(config.dataServers[WEBID]).toBeUndefined();
    expect(config.ontologies.as).toBe('https://override.example/as#');
  });

  it('fails like the SemApps plugins when a Pod document cannot be read', async () => {
    const config = makeConfig(makeTracker());
    config.httpClient = ((url: string) =>
      url.endsWith('/preferences') ? Promise.reject(new Error('403')) : makeTracker().run(url, podDocs)) as FetchFn;
    await expect(loadUserStorage().transformConfig(config)).rejects.toThrow('403');
  });
});

describe('helpers', () => {
  it('reads the WebID from either token format', () => {
    expect(decodeTokenWebId(TOKEN)).toBe(WEBID);
    expect(decodeTokenWebId(`x.${base64url({ webid: WEBID })}.y`)).toBe(WEBID);
    expect(decodeTokenWebId('garbage')).toBeUndefined();
  });

  it('formats container labels like change-case', () => {
    expect(capitalCase('Note')).toBe('Note');
    expect(capitalCase('PodProvider')).toBe('Pod Provider');
    expect(capitalCase('SPARQLEndpoint')).toBe('Sparql Endpoint');
    expect(capitalCase('Version2Draft')).toBe('Version 2 Draft');
  });

  it('accepts a single context URL or an inline context', async () => {
    fetchJson.mockImplementation(async () => ({ json: { '@context': { as: 'https://as.example#' } } }));
    await expect(loadOntologies('https://ctx.example')).resolves.toEqual({ as: 'https://as.example#' });
    await expect(loadOntologies({ foaf: 'http://xmlns.com/foaf/0.1/', n: 3 })).resolves.toEqual({
      foaf: 'http://xmlns.com/foaf/0.1/'
    });
  });
});
