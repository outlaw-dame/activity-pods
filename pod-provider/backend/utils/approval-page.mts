/**
 * The page an ATProto OAuth app (Germ, Bluesky's apps) sends its owner to for approval. It is drawn like the Pod's own
 * approval screen for Solid-OIDC apps (frontend/src/pages/AuthorizePage: SimpleBox, AppHeader, AccessNeedsList) and
 * in the same words, so every app asks the same way. It stays a page of the Pod's own address, not of the frontend:
 * the sign-in and the decision are posted to that address only (services/oauth/oauth-api.service.mts
 * requireBrowserPostOrigin), which is what keeps another site from approving for the owner.
 *
 * Every value from the request or the app is escaped here. The app's logo is shown only from an https address, and
 * without a referrer. The page itself sets no referrer policy: a no-referrer page makes browsers send `Origin: null`
 * on its form posts, which the Pod refuses.
 */

/** What the page shows. Plain strings, escaped by the renderer. */
export interface ApprovalPageInput {
  requestUri: string;
  consentChallenge: string;
  clientId: string;
  /** The scope the app asked for, shown under the technical details. */
  scope: string;
  /** What each permission lets the app do, in plain words. */
  permissions: readonly string[];
  /** What each space grant lets the app do, in plain words. */
  spaces: readonly string[];
  loginHint?: string;
  app: { name?: string; logoUri?: string; verified?: boolean };
  session: { signedIn: boolean; webId?: string };
  primaryColor: string;
}

/**
 * The words of the page. Those the Solid-OIDC screen also shows are the frontend's own (config/messages/en.ts), and a
 * test keeps them equal (tests/approval-page.test.ts).
 */
export const APPROVAL_WORDS = {
  title: 'Authorization required',
  helper: 'To be registered, the app requires the following authorizations',
  required: 'Required access',
  spaces: 'Spaces',
  accept: 'Accept',
  reject: 'Reject',
  verified: 'Verified application',
  signInTitle: 'Sign in to your Pod to continue',
  signInName: 'Handle, username or email',
  signInPassword: 'Password',
  signIn: 'Sign in',
  signedInAs: 'Signed in as',
  details: 'Technical details'
} as const;

/** The same frontend words, under their keys in config/messages/en.ts, for the test that keeps them equal. */
export const FRONTEND_WORD_KEYS: Readonly<Partial<Record<keyof typeof APPROVAL_WORDS, string>>> = {
  title: 'app.page.authorize',
  helper: 'app.helper.authorize_register',
  required: 'app.authorization.required',
  accept: 'app.action.accept',
  reject: 'app.action.reject',
  verified: 'app.message.verified_app'
};

export function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** An https address to show the app's logo from, or undefined. */
export function safeLogo(uri: unknown): string | undefined {
  if (typeof uri !== 'string' || uri.length > 2048) return undefined;
  try {
    const url = new URL(uri);
    if (url.protocol !== 'https:' || url.username || url.password) return undefined;
    return url.href;
  } catch {
    return undefined;
  }
}

/** The host the app is served from, as the Solid screen shows it under the app's name. */
function hostOf(clientId: string): string {
  try {
    return new URL(clientId).host;
  } catch {
    return clientId;
  }
}

// The design tokens of the Pod's frontend (frontend/src/config/tokens.ts), and the frame of its SimpleBox.
const STYLE = (primary: string) => `
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Söhne", "Soehne", "Helvetica Neue", Helvetica, Arial, sans-serif; color: #373737;
    background: radial-gradient(circle at 14% 10%, rgba(91,87,229,0.12), transparent 45%), linear-gradient(180deg, #f5f7fb 0%, #eef2f9 100%);
    min-height: 100vh; display: flex; align-items: center; justify-content: center; }
  .card { width: 100%; min-width: 300px; max-width: 500px; margin: 1em; padding: 16px; background: #fff;
    border-radius: 20px; border: 1px solid rgba(0,0,0,0.08); box-shadow: 0 12px 34px rgba(12,20,33,0.14);
    display: flex; flex-direction: column; row-gap: 8px; }
  .head { display: flex; align-items: flex-start; gap: 7px; }
  .head svg { flex: none; margin-top: 5px; width: 24px; height: 24px; fill: #373737; }
  h1 { font-size: 1.5rem; font-weight: 400; line-height: 1.8rem; margin: 10px 0 0; }
  .helper { margin: 0 0 8px; font-size: 14px; line-height: 1.5; }
  .app { position: relative; padding: 15px 15px 15px 70px; border: 1px solid #3737371a; border-radius: 8px; min-height: 72px; }
  .app img, .app .noicon { position: absolute; top: 15px; left: 15px; width: 40px; height: 40px; border-radius: 8px; }
  .app .noicon { background: #3737370d; }
  .app h2 { font-size: 1.5rem; font-weight: 400; line-height: 1; margin: 0 0 8px; word-break: break-word; }
  .app .host { margin: 5px 0 0; color: #686868; font-style: italic; font-size: 14px; word-break: break-all; }
  .chip { display: inline-flex; align-items: center; gap: 4px; margin-top: 8px; padding: 2px 8px; border-radius: 16px;
    background: #82c754; color: #fff; font-size: 13px; }
  .sub { margin: 8px 0 0; font-size: 14px; font-weight: 500; color: #373737bf; }
  ul { list-style: none; margin: 0; padding: 0; }
  li { display: flex; align-items: center; gap: 16px; padding: 8px 0; font-size: 15px; line-height: 1.4; }
  li svg { flex: none; width: 24px; height: 24px; fill: #373737bf; }
  details { font-size: 13px; color: #373737b3; }
  details summary { cursor: pointer; }
  details code { display: block; margin-top: 6px; padding: 8px; background: #3737370d; border-radius: 8px; word-break: break-all; }
  label { display: block; font-size: 13px; font-weight: 500; color: #373737bf; margin-top: 8px; }
  input[type='text'], input[type='password'] { width: 100%; margin-top: 4px; padding: 8px 12px; font: inherit; font-size: 13px;
    border: 1px solid #dddddd; border-radius: 8px; background: #37373705; color: #686868; }
  input:focus { outline: none; border-color: ${primary}; }
  .actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 8px; }
  button { font: inherit; font-size: 14px; font-weight: 500; min-height: 36px; min-width: 64px; padding: 6px 16px;
    border-radius: 8px; cursor: pointer; }
  .primary { background: ${primary}; color: #fff; border: 0; }
  .outlined { background: transparent; color: #373737bf; border: 1px solid #e7e7e7; }
  .outlined:hover { background: #3737370d; border-color: #dddddd; color: #373737; }
  button:focus-visible { outline: 2px solid ${primary}; outline-offset: 2px; }
  .muted { font-size: 13px; color: #373737b3; margin: 0; word-break: break-all; }
`;

// MUI's Warning and Check icons (Apache-2.0, as the frontend draws them).
const WARNING_ICON =
  '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M1 21h22L12 2zm12-3h-2v-2h2zm0-4h-2v-4h2z"/></svg>';
const CHECK_ICON =
  '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg>';

function list(lines: readonly string[]): string {
  return `<ul>${lines.map(line => `<li>${CHECK_ICON}<span>${escapeHtml(line)}</span></li>`).join('')}</ul>`;
}

export function renderApprovalPage(input: ApprovalPageInput): string {
  const W = APPROVAL_WORDS;
  const name = input.app.name?.trim() || hostOf(input.clientId);
  const logo = safeLogo(input.app.logoUri);
  const hidden =
    `<input type="hidden" name="request_uri" value="${escapeHtml(input.requestUri)}" />` +
    `<input type="hidden" name="consent_challenge" value="${escapeHtml(input.consentChallenge)}" />`;

  const decision = input.session.signedIn
    ? `${input.session.webId ? `<p class="muted">${escapeHtml(W.signedInAs)} ${escapeHtml(input.session.webId)}</p>` : ''}
      <form method="post" action="/oauth/authorize">
        ${hidden}
        <div class="actions">
          <button class="primary" type="submit" name="decision" value="approve">${escapeHtml(W.accept)}</button>
          <button class="outlined" type="submit" name="decision" value="deny">${escapeHtml(W.reject)}</button>
        </div>
      </form>`
    : `<p class="sub">${escapeHtml(W.signInTitle)}</p>
      <form method="post" action="/oauth/session/login">
        ${hidden}
        <label>${escapeHtml(W.signInName)}<input type="text" name="username" value="${escapeHtml(input.loginHint || '')}" autocomplete="username" autocapitalize="none" required /></label>
        <label>${escapeHtml(W.signInPassword)}<input type="password" name="password" autocomplete="current-password" required /></label>
        <div class="actions"><button class="primary" type="submit">${escapeHtml(W.signIn)}</button></div>
      </form>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(W.title)}</title>
  <style>${STYLE(input.primaryColor)}</style>
</head>
<body>
  <main class="card">
    <div class="head">${WARNING_ICON}<h1>${escapeHtml(W.title)}</h1></div>
    <p class="helper">${escapeHtml(W.helper)}</p>
    <div class="app">
      ${logo ? `<img src="${escapeHtml(logo)}" alt="" referrerpolicy="no-referrer" />` : '<span class="noicon"></span>'}
      <h2>${escapeHtml(name)}</h2>
      <p class="host">${escapeHtml(hostOf(input.clientId))}</p>
      ${input.app.verified ? `<span class="chip">${escapeHtml(W.verified)}</span>` : ''}
    </div>
    <p class="sub">${escapeHtml(W.required)}</p>
    ${list(input.permissions)}
    ${input.spaces.length ? `<p class="sub">${escapeHtml(W.spaces)}</p>${list(input.spaces)}` : ''}
    <details><summary>${escapeHtml(W.details)}</summary><code>${escapeHtml(input.scope || 'atproto')}</code></details>
    ${decision}
  </main>
</body>
</html>`;
}
