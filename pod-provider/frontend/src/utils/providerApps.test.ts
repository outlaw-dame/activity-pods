import { describe, it, expect, jest } from '@jest/globals';
import { fetchProviderApps, getAppLaunchUrl, getAppThumbnail, mergeApps } from './providerApps';

const URI = 'https://api.example/activitypods/app';
const paper = {
  id: URI,
  type: ['as:Application', 'interop:Application'],
  'interop:applicationName': 'Paper',
  'oidc:client_uri': 'https://paper.example/'
};

describe('fetchProviderApps', () => {
  it('returns the description of each listed app', async () => {
    const fetchJson = jest.fn(async () => ({ json: paper }));
    expect(await fetchProviderApps([URI], fetchJson)).toEqual([paper]);
    expect(fetchJson).toHaveBeenCalledWith(URI);
  });

  it('leaves out an app that is offline, without losing the others', async () => {
    const fetchJson = async (uri: string) => {
      if (uri !== URI) throw new Error('offline');
      return { json: paper };
    };
    expect(await fetchProviderApps(['https://down.example/app', URI], fetchJson)).toEqual([paper]);
  });

  it('leaves out a description of another app, a web page, and one with an unsafe address', async () => {
    const answer = (json: unknown) => fetchProviderApps([URI], async () => ({ json }));
    expect(await answer({ ...paper, id: 'https://other.example/app' })).toEqual([]);
    expect(await answer(undefined)).toEqual([]);
    expect(await answer({ ...paper, type: 'Person' })).toEqual([]);
    expect(await answer({ ...paper, 'oidc:client_uri': 'javascript:alert(1)' })).toEqual([]);
  });
});

describe('mergeApps', () => {
  it('puts the provider apps first and lists each app once', () => {
    const other = { id: 'https://other.example/app.json' };
    expect(mergeApps([paper], [other, { id: URI }])).toEqual([paper, other]);
  });

  it('still lists the provider apps when the directory cannot be read', () => {
    expect(mergeApps([paper], undefined)).toEqual([paper]);
  });
});

describe('getAppLaunchUrl', () => {
  it('opens the home page of an app without initiated login', () => {
    expect(getAppLaunchUrl(paper, 'https://pod.example/')).toBe('https://paper.example/');
  });

  it('names the provider to an app with initiated login', () => {
    const app = { ...paper, 'oidc:initiate_login_uri': 'https://paper.example/auth/launch' };
    expect(getAppLaunchUrl(app, 'https://pod.example/')).toBe(
      'https://paper.example/auth/launch?iss=https%3A%2F%2Fpod.example%2F'
    );
  });

  it('ignores an initiated login address that is not a web address', () => {
    expect(
      getAppLaunchUrl({ ...paper, 'oidc:initiate_login_uri': 'javascript:alert(1)' }, 'https://pod.example/')
    ).toBe('https://paper.example/');
  });
});

describe('getAppThumbnail', () => {
  it('reads a logo given as a link object or as plain text', () => {
    const logo = 'https://paper.example/logo192.png';
    expect(getAppThumbnail({ 'interop:applicationThumbnail': { id: logo } })).toBe(logo);
    expect(getAppThumbnail({ 'interop:applicationThumbnail': logo })).toBe(logo);
  });

  it('gives no address for an app without a logo', () => {
    expect(getAppThumbnail({})).toBeUndefined();
    expect(getAppThumbnail({ 'interop:applicationThumbnail': {} })).toBeUndefined();
  });
});
