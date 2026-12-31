/**
 * An account that moves here from another ATProto server keeps its DID, so for a while it has everything an account has
 * here (keys, a handle, a repository being filled) while the DID still names the old server. Its identity binding has
 * this status from the first step until the DID document names this server and the account is activated.
 *
 * Such an account signs repository commits here and nothing else, and every reader that wants an active account passes
 * it over (the identity projection shows it as pending).
 */
export const MOVING_IN_STATUS = 'moving-in';
