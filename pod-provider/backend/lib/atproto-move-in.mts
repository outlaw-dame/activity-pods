/**
 * An account that moves here from another ATProto server keeps its DID, so for a while it has everything an account has
 * here (keys, a handle, a repository being filled) while the DID still names the old server. Its identity binding has
 * this status from the first step until the DID document names this server and the account is activated.
 *
 * Such an account signs repository commits here and nothing else, and every reader that wants an active account passes
 * it over (the identity projection shows it as pending).
 */
export const MOVING_IN_STATUS = 'moving-in';

const APPVIEW = 'did:web:api.bsky.app#bsky_appview';
/** Only what the move needs: the change of identity, turning the old account off, its mail state, its settings. */
export const MOVE_IN_SCOPE = [
  'atproto',
  'account:email',
  'account:status?action=manage',
  'identity:*',
  `rpc:app.bsky.actor.getPreferences?aud=${encodeURIComponent(APPVIEW)}`
].join(' ');

/** Whether a session may do what a move can't do without. Scopes come back as the server writes them. */
export function mayChangeIdentity(scope: string): boolean {
  return scope.split(' ').some(item => item === 'identity:*' || item === 'identity?attr=*');
}

/** A name as people paste it: with an @, a link's prefix, or characters that do not show. */
export function tidyHandle(input: unknown): string {
  return String(input ?? '')
    .normalize('NFKC')
    .replace(/[\p{Cc}\p{Cf}\s]/gu, '')
    .replace(/^(?:https?:\/\/)?(?:bsky\.app|blacksky\.community)\/profile\//iu, '')
    .replace(/^(?:at:\/\/|@)/u, '')
    .replace(/\/.*$/u, '')
    .toLowerCase();
}
