jest.mock('../config/config', () => ({ BASE_URL: 'https://pods.example/' }));

const { describePermissions, grantableScope } = require('../utils/oauth-permissions.mts');
const { OauthApiService } = require('../services/oauth/oauth-api.service.mts');
const { OauthParService } = require('../services/oauth/oauth-par.service.mts');
const { OauthAuthorizationService } = require('../services/oauth/oauth-authorization.service.mts');
const {
  OauthAuthorizationServerMetadataService
} = require('../services/oauth/oauth-authorization-server-metadata.service.mts');
const {
  OauthProtectedResourceMetadataService
} = require('../services/oauth/oauth-protected-resource-metadata.service.mts');

const ISSUER = 'https://pods.example';

describe('the scope an app is recorded with', () => {
  test('keeps granular scopes once and drops what this server does not understand', () => {
    expect(
      grantableScope([
        'atproto',
        'repo:com.example.note',
        'repo:com.example.note',
        'blob:image/*',
        'space:com.example.group',
        'repo:com.example.*',
        'rpc:*?aud=*',
        'future:thing'
      ])
    ).toEqual({ scope: 'atproto repo:com.example.note blob:image/* space:com.example.group' });
  });

  test('refuses a request without atproto, with permission sets, or with too many scopes', () => {
    expect(grantableScope(['repo:com.example.note']).refusal).toMatch('must include atproto');
    expect(grantableScope(['atproto', 'include:com.example.auth']).refusal).toMatch('permission sets');
    expect(grantableScope(['atproto', 'include?nsid=com.example.auth']).refusal).toMatch('permission sets');
    const many = Array.from({ length: 256 }, (_, i) => `repo:com.example.a${i}`);
    expect(grantableScope(['atproto', ...many]).refusal).toMatch('at most 256');
  });

  test('is what the pushed request stores, with the way the app wants its answer', async () => {
    const redirect = 'https://app.example/';
    const requested = 'atproto repo:com.example.note future:thing';
    const set = jest.fn<Promise<string>, [key: string, value: string, ...options: unknown[]]>(async () => 'OK');
    const svc = { settings: { keyPrefix: 'par', parTtlSec: 90 }, redis: { set } };
    const params = {
      client_id: 'https://app.example/client.json',
      redirect_uri: redirect,
      response_type: 'code',
      scope: requested,
      code_challenge: 'c'.repeat(43),
      code_challenge_method: 'S256',
      dpop_jkt: 'thumbprint'
    };
    const create = (extra: Record<string, unknown>) =>
      OauthParService.actions.create.handler.call(svc, {
        params: { ...params, ...extra },
        call: async () => ({ redirect_uris: [redirect], scope: requested })
      });
    await create({ response_mode: 'fragment' });
    expect(JSON.parse(set.mock.calls[0]![1])).toMatchObject({
      scope: 'atproto repo:com.example.note',
      responseMode: 'fragment'
    });
    await expect(create({ response_mode: 'form_post' })).rejects.toMatchObject({ type: 'INVALID_PAR_REQUEST' });
    await expect(create({ scope: 'atproto repo:com.example.other' })).rejects.toMatchObject({ type: 'INVALID_SCOPE' });
    expect(set).toHaveBeenCalledTimes(1);
  });
});

describe('the approval page', () => {
  test('says in plain words what each permission allows', () => {
    expect(
      describePermissions(
        'atproto repo:app.bsky.feed.post?action=create repo?collection=com.example.a&collection=com.example.b repo:*?action=delete ' +
          'blob:image/* blob:application/x-sqlite3 rpc:com.example.getThing?aud=did:web:api.example%23svc'
      )
    ).toEqual([
      'See my account name and that I signed in',
      'Create posts for me',
      'Create, update and delete com.example.a records and com.example.b records for me',
      'Delete any of my public records',
      'Upload images for me',
      'Upload application/x-sqlite3 files for me',
      'Call com.example.getThing as me on did:web:api.example#svc'
    ]);
    expect(describePermissions('atproto transition:generic')[1]).toMatch('any of my public records');
    expect(describePermissions('atproto account:email')[1]).toMatch('does not let apps');
  });

  test("says what people know in the words of the Pod's Solid-OIDC approval screen", () => {
    expect(
      describePermissions(
        'atproto repo:app.bsky.graph.follow repo?collection=app.bsky.feed.like&collection=app.bsky.feed.repost&action=create&action=delete ' +
          'repo?collection=app.bsky.feed.post&collection=com.example.note'
      )
    ).toEqual([
      'See my account name and that I signed in',
      'Follow and unfollow people for me',
      'Update follows for me',
      'Like and unlike posts for me',
      'Boost and unboost posts for me',
      'Post, reply, edit and delete posts as me',
      'Create, update and delete com.example.note records for me'
    ]);
    // Editing is named whenever the app may update, and left out only when it may not.
    expect(describePermissions('atproto repo:app.bsky.feed.post?action=create&action=delete')[1]).toBe(
      'Post, reply and delete posts as me'
    );
    expect(describePermissions('atproto repo:app.bsky.feed.post')[1]).toBe('Post, reply, edit and delete posts as me');
    expect(describePermissions('atproto repo:app.bsky.feed.post?action=create&action=update')[1]).toBe(
      'Create and update posts for me'
    );
    expect(describePermissions('atproto repo:app.bsky.feed.generator')[1]).toBe('Publish, edit and delete feeds as me');
    expect(describePermissions('atproto repo:app.bsky.feed.generator?action=create&action=delete')[1]).toBe(
      'Publish and delete feeds as me'
    );
    expect(describePermissions('atproto repo:social.coves.community.comment')[1]).toBe(
      'Comment in communities, and edit and delete comments as me'
    );
    expect(describePermissions('atproto repo:social.coves.feed.vote?action=create&action=delete')[1]).toBe(
      'Vote on posts in communities for me'
    );
    // Without both create and delete, the actions are named as they are.
    expect(describePermissions('atproto repo:app.bsky.graph.follow?action=create')[1]).toBe('Create follows for me');
  });

  test('shows them, escaped', () => {
    const svc: Record<string, (...args: unknown[]) => unknown> = {};
    for (const [name, fn] of Object.entries<(...args: unknown[]) => unknown>(OauthApiService.methods))
      svc[name] = fn.bind(svc);
    const html = svc.renderAuthorizePage!(
      { scope: 'atproto repo:com.example.note', client_id: 'https://app.example/<b>' },
      { hasSession: true, webId: 'https://pods.example/alice' }
    );
    expect(html).toContain('<span>Create, update and delete com.example.note records for me</span>');
    expect(html).not.toContain('<b>');
  });
});

/** A metadata service's schema, as far as these tests call it. */
interface MetadataService {
  settings: unknown;
  actions: { getMetadata: { handler: (this: { settings: unknown }) => Promise<Record<string, unknown>> } };
}

describe('what ATProto clients check before and after sign-in', () => {
  const metadata = (service: MetadataService) =>
    service.actions.getMetadata.handler.call({ settings: service.settings });

  test('no issuer or origin ends in a slash, and both documents name the same server', async () => {
    const server = await metadata(OauthAuthorizationServerMetadataService);
    const resource = await metadata(OauthProtectedResourceMetadataService);
    expect(server.issuer).toBe(ISSUER);
    expect(resource).toMatchObject({ resource: ISSUER, authorization_servers: [ISSUER] });
    expect(server).toMatchObject({
      require_pushed_authorization_requests: true,
      authorization_response_iss_parameter_supported: true
    });
    expect(server.scopes_supported).toEqual(expect.arrayContaining(['atproto', 'repo:*', 'blob:*/*']));
  });

  test('the answer names the server, in the query or the fragment as the app asked', async () => {
    const answer = async (responseMode: string | undefined) => {
      const replies: Record<string, unknown> = {
        'oauth-consent-challenge.consume': { requestUri: 'urn:x', fingerprint: 'fingerprint', csrfHash: 'h' },
        'oauth-consent-challenge.verifyCsrf': true,
        'oauth-par.consume': { redirectUri: 'https://app.example/cb?a=1', responseMode, state: 's t' }
      };
      const { redirect_uri: url } = await OauthAuthorizationService.actions.authorize.handler.call(
        { settings: OauthAuthorizationService.settings, ...OauthAuthorizationService.methods },
        {
          params: { request_uri: 'urn:x', decision: 'deny', requestFingerprint: 'fingerprint' },
          call: async (action: string) => replies[action]
        }
      );
      return new URL(url);
    };
    const expected = { error: 'access_denied', state: 's t', iss: ISSUER };
    const query = await answer(undefined);
    expect(Object.fromEntries(query.searchParams)).toEqual({ a: '1', ...expected });
    expect(query.hash).toBe('');
    const fragment = await answer('fragment');
    expect(fragment.search).toBe('?a=1');
    expect(Object.fromEntries(new URLSearchParams(fragment.hash.slice(1)))).toEqual(expected);
  });
});
