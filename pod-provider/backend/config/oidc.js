const urlJoin = require('url-join');

// OIDC errors can contain untrusted OAuth request parameters. Never render
// them as HTML or log token-bearing Error objects.
const ERROR_HTML_ENTITIES = Object.freeze({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
});
function escapeOidcError(value) {
  return String(value ?? '').slice(0, 2048).replace(/[&<>"']/gu, char => ERROR_HTML_ENTITIES[char]);
}

// The provider signs its session and interaction cookies with this key. Without
// one, oidc-provider fails on the first cookie it sets, so every authorization
// request answers 500 while discovery still works. Refuse to start instead.
const MIN_COOKIE_SECRET_LENGTH = 32;
// ID token lifetimes (ttl.IdToken): a year for an app that can't renew its sign-in, an hour for one that can.
const ID_TOKEN_SECONDS = 31536000;
const ID_TOKEN_RENEWING_SECONDS = 3600;
function assertCookieSecret(secret) {
  // Surrounding whitespace doesn't count: 32 spaces is not a key.
  if (typeof secret !== 'string' || secret.trim().length < MIN_COOKIE_SECRET_LENGTH) {
    throw new Error(
      `SEMAPPS_COOKIE_SECRET must be set to a random value of at least ${MIN_COOKIE_SECRET_LENGTH} characters ` +
        '(e.g. openssl rand -base64 48); the OIDC provider cannot sign its session cookies without it'
    );
  }
  return secret;
}

// For an error that is not an OIDC protocol error, log only its class name and
// Node error code (both fixed identifiers), never its message.
function unexpectedErrorKind(error) {
  if (!(error instanceof Error)) return {};
  const kind = {};
  const name = error.constructor && error.constructor.name;
  if (typeof name === 'string' && /^[A-Za-z]{1,40}$/u.test(name)) kind.errorName = name;
  if (typeof error.code === 'string' && /^ERR_[A-Z0-9_]{1,60}$/u.test(error.code)) kind.nodeCode = error.code;
  return kind;
}

// Inspired from https://github.com/CommunitySolidServer/CommunitySolidServer/blob/15a929a87e4ce00c0ed266e296405c8e4a22d4a7/config/identity/handler/base/provider-factory.json#L30
module.exports = (settings, privateJwk) => ({
  claims: {
    // auth_time and amr let middlewares/oidc-token-fence.mts refuse a token by when and how the person signed in.
    // amr does not tell the app which passkey was used (utils/oidc-credential-fence.mts).
    openid: ['azp', 'auth_time', 'amr'],
    webid: ['webid']
  },
  extraParams: [
    'is_signup' // Used to recognize signup requests
  ],
  // Default client settings that might not be defined.
  // Mostly relevant for WebID clients.
  clientDefaults: { id_token_signed_response_alg: privateJwk.alg },
  clockTolerance: 120,
  cookies: {
    keys: [assertCookieSecret(settings.cookieSecret)],
    long: { signed: true, maxAge: 86400000 },
    short: { signed: true }
  },
  enabledJWA: {
    dPoPSigningAlgValues: [
      'RS256',
      'RS384',
      'RS512',
      'PS256',
      'PS384',
      'PS512',
      'ES256',
      'ES256K',
      'ES384',
      'ES512',
      'EdDSA'
    ]
  },
  features: {
    claimsParameter: { enabled: true },
    clientCredentials: { enabled: true },
    devInteractions: { enabled: false },
    dPoP: { enabled: true },
    introspection: { enabled: true },
    registration: { enabled: true },
    // The /.oidc/auth/session/end endpoint is being called when you disconnect from the Pod provider
    // It has the effect of destroying the session and the grants of the logged user's apps, except those with
    // offline_access: as in OpenID Connect, an app the person let stay signed in keeps renewing until it is removed
    // The code below automatically accept the global logout, to avoid showing an additional form to the user
    rpInitiatedLogout: {
      enabled: true,
      // Automatically submit the form
      logoutSource: async (ctx, form) => {
        // Simulate button click
        form = form.replace('</form>', '<input type="hidden" name="logout" value="yes"/></form>');
        ctx.body = `
          <!DOCTYPE html>
          <head>
            <script>
              document.addEventListener('DOMContentLoaded', function () { document.forms[0].submit() });
            </script>
          </head>
          <body>
            ${form}
            <noscript>
              <button autofocus type="submit" form="op.logoutForm" value="yes" name="logout">Continue</button>
            </noscript>
          </body>
          </html>
        `;
      },
      // Redirect to the frontend
      postLogoutSuccessSource: async ctx => {
        ctx.body = `
          <!DOCTYPE html>
          <head>
            <script>
              window.location.href = "${settings.frontendUrl}";
            </script>
          </head>
          <body>
            <noscript>
              <h1>Success !</h1>
            </noscript>
          </body>
          </html>
        `;
      }
    },
    revocation: { enabled: true },
    userinfo: { enabled: false }
  },
  jwks: { keys: [privateJwk] },
  // Returns the id_token https://solid.github.io/authentication-panel/solid-oidc/#tokens-id
  // Some fields are still missing, see https://github.com/CommunitySolidServer/CommunitySolidServer/issues/1154#issuecomment-1040233385
  findAccount: async (ctx, sub) => ({
    accountId: sub,
    async claims() {
      return { sub, webid: sub, azp: ctx.oidc.client?.clientId };
    }
  }),
  // Since the login and consent forms are on a separated frontend, we must redirect to it
  // The /.oidc/login-completed and /.oidc/consent-completed endpoint will take care of finishing the interaction
  interactions: {
    url: async (ctx, interaction) => {
      switch (interaction?.prompt?.name) {
        // prompt=consent, which an app sends with offline_access to get a refresh token, is answered on the same
        // page: the person's "Continue" there is the consent (services/solid/solid-oidc.mts browserInteraction).
        case 'consent':
        case 'login': {
          // oidc-provider scopes its signed interaction cookie to this path.
          // The same endpoint receives the authenticated form completion.
          return urlJoin(settings.baseUrl, '/.oidc/login-completed');
        }

        default: {
          throw new Error('Unsupported OIDC interaction');
        }
      }
    }
  },
  // Inspired from https://github.com/panva/node-oidc-provider/blob/main/recipes/skip_consent.md
  async loadExistingGrant(ctx) {
    const grant = new ctx.oidc.provider.Grant({
      clientId: ctx.oidc.client.clientId,
      accountId: ctx.oidc.session.accountId
    });
    // offline_access only when this request kept it (oidc-provider drops it unless the app registered the
    // refresh_token grant and asked with prompt=consent) and the person has just answered the consent prompt on the
    // login page. loadGrant also runs before that interaction; a grant made then stays short and is not used.
    // Such a grant lives as long as its refresh tokens (ttl.Grant).
    const requested = new Set(String(ctx.oidc.params?.scope || '').split(' '));
    const offline = requested.has('offline_access') && Boolean(ctx.oidc.result?.consent);
    grant.addOIDCScope(offline ? 'openid profile offline_access webid' : 'openid profile webid');
    await grant.save();
    return grant;
  },
  // A public client (an app, with no secret) gets a refresh token only from a code exchange that sent a DPoP
  // proof, so the refresh token is bound to the app's key and oidc-provider refuses a renewal without that key: an
  // unbound one would work for anyone who copied it. A client that authenticates with a secret is as before.
  // A renewal token is replaced once a tenth of its life has passed (about 34 hours of two weeks). oidc-provider's
  // default waits for 70%, so a token renewed early expired unreplaced: an app idle for the rest of its life couldn't
  // renew. Replacing it on every renewal would make that safe too, but using a spent token again revokes the whole
  // sign-in, so an app retrying a renewal whose answer it lost would be signed out. The tokens are bound to the app's
  // DPoP key, so a stolen one is useless anyway; replacing them is about their lifetime. An app away up to about 12 days
  // still renews. After a year the last token is final, as by default.
  rotateRefreshToken: ctx => {
    const refreshToken = ctx.oidc.entities.RefreshToken;
    if (refreshToken.totalLifetime() >= 365.25 * 24 * 60 * 60) return false;
    return refreshToken.ttlPercentagePassed() >= 10;
  },
  async issueRefreshToken(ctx, client, code) {
    if (!client.grantTypeAllowed('refresh_token') || !code.scopes.has('offline_access')) return false;
    return client.clientAuthMethod !== 'none' || Boolean(ctx.oidc.entities?.AccessToken?.jkt);
  },
  // Solid OIDC requires pkce https://solid.github.io/solid-oidc/#concepts
  pkce: { methods: ['S256'], required: () => true },
  scopes: ['openid', 'profile', 'offline_access', 'webid'],
  subjectTypes: ['public'],
  ttl: {
    AccessToken: 3600,
    AuthorizationCode: 600,
    BackchannelAuthenticationRequest: 600,
    ClientCredentials: 600,
    DeviceCode: 600,
    // A grant is made for each sign-in (loadExistingGrant) and only its tokens use it afterwards. Without
    // offline_access it only has to outlive the code exchange, so it stays short. With it, the app's refresh tokens
    // look it up on every renewal, so it lives as long as they can be renewed (oidc-provider stops rotating a
    // refresh token after a year). A refresh is refused once the app is no longer registered for the account
    // (utils/oidc-app-approval.mts), so removing an app still ends its renewals.
    Grant: (ctx, grant) =>
      String(grant?.openid?.scope || '').split(' ').includes('offline_access') ? 31536000 : 30,
    // Apps call the Pod with the ID token itself. An app that can renew its sign-in (a refresh token comes with this
    // ID token, which for a public client means it is bound to the app's DPoP key) gets one hour, as on Community
    // Solid Server, so a leaked token stops working within the hour; the app renews before then. An app that can't
    // renew keeps one year, or it would be signed out every hour: apps made with SemApps' sign-in library
    // (@semapps/auth-provider, the ActivityPods app framework) keep only the ID token and never renew. Removing an app
    // still ends both at once (utils/oidc-app-approval.mts).
    IdToken: ctx => (ctx?.oidc?.entities?.RefreshToken ? ID_TOKEN_RENEWING_SECONDS : ID_TOKEN_SECONDS),
    // 3 hours, just in case the user take long to login or authorize. Community Solid Server uses one hour (3600s)
    // If interaction expires on authorization, an error notification will be shown. If the user tries to install again the app, it will work.
    Interaction: 10800,
    // Two weeks, ATProto OAuth's limit for a public client's refresh token, and replaced with a new two weeks once a
    // tenth of it has passed (rotateRefreshToken). A sign-in's renewals still end with its grant, after a year. Kept
    // equal to REFRESH_TOKEN_SECONDS in utils/oidc-app-approval.mts.
    RefreshToken: 1209600,
    // Keep session open for one year, like the ID token. On Community Solid Server, it is 14 days (1209600s)
    Session: 31536000
  },
  renderError: async (ctx, out, error) => {
    const errorCode = typeof error?.error === 'string' &&
      /^[a-z_]{1,48}$/u.test(error.error) ? error.error : 'unspecified';
    const statusCode = Number.isSafeInteger(error?.statusCode) ? error.statusCode : null;
    console.error('OIDC error response', {
      errorCode,
      statusCode,
      ...(errorCode === 'unspecified' ? unexpectedErrorKind(error) : {})
    });
    ctx.type = 'html';
    ctx.body = `
      <!DOCTYPE html>
      <head>
        <title>Error</title>
      </head>
      <body>
        <div>
          <h1>Error</h1>
          ${Object.entries(out && typeof out === 'object' ? out : {}).slice(0, 16)
            .map(([key, value]) => `<pre><strong>${escapeOidcError(key)}</strong>: ${escapeOidcError(value)}</pre>`)
            .join('')}
        </div>
      </body>
      </html>
    `;
  }
});

module.exports.ID_TOKEN_SECONDS = ID_TOKEN_SECONDS;
module.exports.ID_TOKEN_RENEWING_SECONDS = ID_TOKEN_RENEWING_SECONDS;
