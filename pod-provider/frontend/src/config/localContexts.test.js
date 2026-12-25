import fs from 'fs';
import path from 'path';

/*
 * Signing in with www.w3.org unreachable, through the real jsonld library and
 * the real SemApps data provider: only the network is replaced.
 */
jest.mock('react-admin', () => ({ fetchUtils: { fetchJson: jest.fn() } }));
// change-case ships as ESM only.
jest.mock('change-case', () => ({ capitalCase: value => value }));
// jsonld's network client, replaced below; it can't be loaded inside Jest.
jest.mock('@digitalbazaar/http-client', () => ({}));

const { fetchUtils } = require('react-admin');
const jsonld = require('jsonld');

const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const BASE = 'https://pod.example';
const BACKEND_CONTEXT = `${BASE}/.well-known/context.jsonld`;
const WEBID = `${BASE}/alice`;
const DATA = `${WEBID}/data`;
const CONTEXT = [AS_CONTEXT, BACKEND_CONTEXT];

const docs = {
  [BACKEND_CONTEXT]: {
    '@context': { solid: 'http://www.w3.org/ns/solid/terms#', pim: 'http://www.w3.org/ns/pim/space#' }
  },
  [WEBID]: {
    '@context': CONTEXT,
    id: WEBID,
    type: 'Person',
    name: 'Alice',
    'pim:storage': DATA,
    'solid:publicTypeIndex': `${DATA}/public-type-index`
  },
  [`${DATA}/public-type-index`]: {
    '@context': CONTEXT,
    'solid:hasTypeRegistration': { 'solid:forClass': 'as:Note', 'solid:instanceContainer': `${DATA}/as/note` }
  }
};

const requests = [];
const network = async url => {
  requests.push(url);
  if (!(url in docs)) throw new TypeError(`Failed to fetch ${url}`);
  return JSON.parse(JSON.stringify(docs[url]));
};

// Stands in for jsonld's own network loader, so it must be set before localContexts wraps it.
jsonld.documentLoader = async url => ({ contextUrl: null, documentUrl: url, document: await network(url) });

const { dataProvider } = require('@semapps/semantic-data-provider');
const { default: loadUserStorage } = require('./loadUserStorage');

const token = `x.${btoa(JSON.stringify({ webId: WEBID }))}.x`;

describe('with www.w3.org unreachable', () => {
  let posted;

  beforeEach(() => {
    requests.length = 0;
    posted = [];
    window.localStorage.setItem('token', token);
    jest.spyOn(console, 'log').mockImplementation(() => {});
    fetchUtils.fetchJson.mockImplementation(async (url, options = {}) => {
      if (options.method === 'PUT') {
        posted.push(JSON.parse(options.body));
        return { json: undefined, headers: new Headers() };
      }
      return { json: await network(url), headers: new Headers() };
    });
  });

  const makeProvider = () =>
    dataProvider({
      dataServers: { podProvider: { authServer: true, baseUrl: BASE, containers: [] } },
      resources: { Actor: { types: ['as:Person'] } },
      jsonContext: CONTEXT,
      returnFailedResources: true,
      plugins: [loadUserStorage()]
    });

  it('loads the data needed to sign in', async () => {
    const provider = makeProvider();

    const dataServers = await provider.getDataServers();
    expect(dataServers[WEBID].containers[0]).toMatchObject({
      path: '/as/note',
      types: ['https://www.w3.org/ns/activitystreams#Note']
    });

    const { data: profile } = await provider.getOne('Actor', { id: WEBID });
    expect(profile).toMatchObject({ id: WEBID, name: 'Alice', 'pim:storage': DATA });

    expect(requests).toContain(BACKEND_CONTEXT);
    expect(requests.filter(url => new URL(url).hostname === 'www.w3.org')).toEqual([]);
  });

  it('keeps the public context address in the data it sends', async () => {
    await makeProvider().update('Actor', { id: WEBID, data: { id: WEBID, name: 'Alice B.' } });
    expect(posted).toEqual([{ '@context': CONTEXT, id: WEBID, name: 'Alice B.' }]);
  });
});

it('bundles the same context as the backend', () => {
  const read = file => JSON.parse(fs.readFileSync(path.resolve(__dirname, file), 'utf8'));
  expect(read('context-as.json')).toEqual(read('../../../backend/config/context-as.json'));
});
