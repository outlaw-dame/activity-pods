// The ATProto OAuth approval page is drawn and worded like the Pod's approval screen for Solid-OIDC apps, so every
// app asks the same way (utils/approval-page.mts).
jest.mock('../config/config', () => ({ BASE_URL: 'https://pods.example' }));
const { APPROVAL_WORDS, FRONTEND_WORD_KEYS, renderApprovalPage, safeLogo } = require('../utils/approval-page.mts');
const frontendEnglish = require('../../frontend/src/config/messages/en.ts').default;

const base = {
  requestUri: 'urn:ietf:params:oauth:request_uri:req-1',
  consentChallenge: 'challenge-1',
  clientId: 'https://germ.example/client-metadata.json',
  scope: 'atproto repo:app.bsky.graph.follow',
  permissions: ['See my account name and that I signed in', 'Follow and unfollow people for me'],
  spaces: [],
  app: { name: 'Germ', logoUri: 'https://germ.example/logo.png' },
  session: { signedIn: true, webId: 'https://pods.example/alice' },
  primaryColor: '#7954f5'
};

function frontendWord(key: string): unknown {
  return key
    .split('.')
    .reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], frontendEnglish);
}

test('says what the Solid-OIDC screen says, in the same words', () => {
  for (const [word, key] of Object.entries(FRONTEND_WORD_KEYS)) {
    expect([word, frontendWord(key as string)]).toEqual([word, APPROVAL_WORDS[word as keyof typeof APPROVAL_WORDS]]);
  }
});

test('the app and what it may do, with the technical scope only under the details', () => {
  const html = renderApprovalPage(base);
  expect(html).toContain('<h1>Authorization required</h1>');
  expect(html).toContain('<h2>Germ</h2>');
  expect(html).toContain('<p class="host">germ.example</p>');
  expect(html).toContain('<img src="https://germ.example/logo.png"');
  expect(html).toContain('<span>Follow and unfollow people for me</span>');
  expect(html.indexOf('repo:app.bsky.graph.follow')).toBeGreaterThan(html.indexOf('<details>'));
  expect(html).not.toContain('Verified application');
  expect(renderApprovalPage({ ...base, app: { ...base.app, verified: true } })).toContain('Verified application');
});

test('signed in: Accept is the main button and Reject the outlined one, both posted to this address', () => {
  const html = renderApprovalPage(base);
  // A no-referrer page makes browsers send Origin: null on these posts, which requireBrowserPostOrigin refuses.
  expect(html).not.toMatch(/<meta[^>]+name="referrer"/);
  expect(html).toContain('referrerpolicy="no-referrer"');
  expect(html).toContain('<form method="post" action="/oauth/authorize">');
  expect(html).toMatch(/<button class="primary" type="submit" name="decision" value="approve">Accept<\/button>/);
  expect(html).toMatch(/<button class="outlined" type="submit" name="decision" value="deny">Reject<\/button>/);
  expect(html).toContain('value="challenge-1"');
  expect(html).not.toContain('/oauth/session/login');
});

test('the page loads nothing but the app logo and cannot be framed', () => {
  const { OauthApiService } = require('../services/oauth/oauth-api.service.mts');
  const ctx = { meta: {} as { $responseHeaders?: Record<string, string> } };
  OauthApiService.methods.setHtmlResponse(ctx);
  const csp = ctx.meta.$responseHeaders!['Content-Security-Policy']!;
  expect(csp).toContain("default-src 'none'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).toContain('img-src https:');
  expect(csp).not.toContain('script-src');
  expect(csp).not.toContain('form-action');
});

test('signed out: only the sign-in, with the name the app gave', () => {
  const html = renderApprovalPage({ ...base, loginHint: 'alice.pods.example', session: { signedIn: false } });
  expect(html).toContain('<form method="post" action="/oauth/session/login">');
  expect(html).toContain('value="alice.pods.example"');
  expect(html).not.toContain('value="approve"');
});

test('escapes everything from the request and the app, and shows a logo only from https', () => {
  const html = renderApprovalPage({
    ...base,
    clientId: 'https://evil.example/"><script>x</script>',
    scope: 'atproto <b>',
    permissions: ['<img src=x onerror=alert(1)>'],
    spaces: ['<i>space</i>'],
    loginHint: '"><b>',
    app: { name: '<script>alert(1)</script>', logoUri: 'javascript:alert(1)' },
    session: { signedIn: false }
  });
  expect(html).not.toMatch(/<script>|<b>|<i>|onerror=alert\(1\)>/);
  expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  expect(html).not.toContain('javascript:');
  expect(safeLogo('http://app.example/logo.png')).toBeUndefined();
  expect(safeLogo('https://user:pass@app.example/logo.png')).toBeUndefined();
  expect(safeLogo('https://app.example/logo.png')).toBe('https://app.example/logo.png');
});
