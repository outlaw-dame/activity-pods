jest.mock('../config/config', () => ({ BASE_URL: 'https://pods.example' }));

const { OauthApiService: serviceDefinition } = require('../services/oauth/oauth-api.service.mts');

// The service methods the tests call, bound to a bare object as `this`.
interface ConsentPageMethods {
  describeSpaceGrants(scope: string): string[];
  renderAuthorizePage(context: Record<string, unknown>, state: { hasSession: boolean; webId: string }): string;
}
type ServiceMethod = (this: unknown, ...args: unknown[]) => unknown;

function service() {
  const svc: Record<string, ServiceMethod> = {};
  for (const [name, fn] of Object.entries(serviceDefinition.methods as Record<string, ServiceMethod>))
    svc[name] = fn.bind(svc);
  return svc as unknown as ConsentPageMethods;
}

describe('oauth consent: space grants in plain words', () => {
  test('describes whose spaces, which actions, collections and manage rights', () => {
    const lines = service().describeSpaceGrants(
      'atproto space:com.example.group?collection=com.example.note&action=read&action=create ' +
        'space:*?authority=*&action=read_self space:com.example.club?authority=did:plc:abc&manage=update space:com.example.bare'
    );
    expect(lines).toEqual([
      'Spaces of com.example.group, my own: read everything in them; create records in com.example.note',
      "Spaces of any type, anyone's: read my own records in them",
      "Spaces of com.example.club, did:plc:abc's: read everything in them; write nothing (no collections named); change their settings and who is in them",
      'Spaces of com.example.bare, my own: read everything in them; write nothing (no collections named)'
    ]);
  });

  test('says member changes and other manage rights in plain words, and drops unknown ones', () => {
    expect(
      service().describeSpaceGrants(
        'space:com.example.club?manage=create&manage=update&manage=delete&manage=x&manage=toString'
      )
    ).toEqual([
      'Spaces of com.example.club, my own: read everything in them; write nothing (no collections named); ' +
        'create new spaces, change their settings and who is in them, delete them'
    ]);
  });

  test('renders escaped list items on the approval page, and nothing without space grants', () => {
    const svc = service();
    expect(
      svc.renderAuthorizePage({ scope: 'atproto transition:generic' }, { hasSession: true, webId: '' })
    ).not.toContain('<p class="sub">Spaces</p>');
    const html = svc.renderAuthorizePage(
      { scope: 'atproto space:<b>?collection=%3Cx%3E', client_id: 'https://app.example/client-metadata.json' },
      { hasSession: true, webId: 'https://pods.example/alice' }
    );
    expect(html).toContain('<p class="sub">Spaces</p>');
    expect(html).not.toContain('<b>');
    expect(html).toContain('&lt;b&gt;');
  });
});
