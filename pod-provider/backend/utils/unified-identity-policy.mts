/**
 * Canonical NEW-account provisioning policy for Paper/ActivityPods.
 * A profile may expose optional protocols, but a created account may NOT
 * silently omit any of these three mandatory identity components.
 */
export const IDENTITY_PROTOCOLS = Object.freeze({
  solid: true,
  activitypub: true,
  atproto: true
});

export interface UnifiedIdentityProtocols {
  solid: true;
  activitypub: true;
  atproto: true;
  didMethod: 'plc';
}

// Untrusted request bodies are read field by field; nothing is assumed about
// their shape until it has been checked.
type LooseRecord = Readonly<Record<string, unknown>>;

const field = (value: unknown, key: string): unknown => (value as LooseRecord | null | undefined)?.[key];

function hasExplicitDisable(input: unknown): boolean {
  // The internal service may be called directly, bypassing the HTTP adapter's
  // normalization. Enforce the same opt-out restriction on either shape.
  return ['solid', 'activitypub', 'atproto'].some(kind =>
    field(input, kind) === false ||
    field(field(input, kind), 'enabled') === false ||
    field(field(input, 'protocols'), kind) === false ||
    field(field(field(input, 'protocols'), kind), 'enabled') === false
  );
}
export function isCanonicalHttpsWebId(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  try {
    const uri = new URL(value);
    // A syntactically valid and normalized HTTPS actor URI must not carry
    // userinfo credentials. Requiring canonical serialization also avoids
    // binding two identities that differ only by URL normalization.
    return uri.protocol === 'https:' &&
      uri.hostname.length > 0 &&
      uri.username === '' && uri.password === '' &&
      uri.href === value;
  } catch {
    return false;
  }
}
/**
 * This create endpoint is exclusively for NEW identities. Importing,
 * migrating, linking or repairing existing WebIDs/DIDs is a different,
 * consent-bound workflow. Reject such fields before any reservation,
 * username registration, signing key or PLC side effect.
 */
const EXISTING_IDENTITY_FIELDS = Object.freeze([
  'accountId', 'canonicalAccountId', 'existingAccountId',
  'webId', 'existingWebId', 'actorId', 'activityPubActorId',
  'did', 'atprotoDid', 'existingDid', 'sourceDid',
  'importDid', 'migration', 'migrate', 'import',
  'linkExisting', 'fromAccountId', 'fromDid'
]);
function requestsExistingIdentity(input: unknown): boolean {
  if (!input || typeof input !== 'object') return false;
  const scopes = [
    input,
    field(input, 'atproto'),
    field(field(input, 'protocols'), 'atproto'),
    field(input, 'activitypub'),
    field(field(input, 'protocols'), 'activitypub'),
    field(input, 'solid'),
    field(field(input, 'protocols'), 'solid')
  ];
  return scopes.some(value => value && typeof value === 'object' &&
    (EXISTING_IDENTITY_FIELDS.some(key => Object.prototype.hasOwnProperty.call(value, key)) ||
     field(value, 'force') === true || field(value, 'recover') === true || field(value, 'repair') === true));
}
export function assertUnifiedRequest(input: unknown): UnifiedIdentityProtocols {
  if (requestsExistingIdentity(input)) {
    throw Object.assign(
      new Error('UNIFIED_ACCOUNT_NEW_ONLY: use a separate consented migration/linking flow for existing identities'),
      { code: 'UNIFIED_ACCOUNT_NEW_ONLY' }
    );
  }
  if (!input || typeof input !== 'object' || Array.isArray(input) || hasExplicitDisable(input) ||
      field(field(input, 'atproto'), 'didMethod') &&
      !['plc','did:plc'].includes(field(field(input, 'atproto'), 'didMethod') as string)) {
    throw Object.assign(
      new Error('UNIFIED_IDENTITY_REQUIRED: WebID, ActivityPub and did:plc are mandatory'),
      { code: 'UNIFIED_IDENTITY_REQUIRED' }
    );
  }
  return { ...IDENTITY_PROTOCOLS, didMethod: 'plc' };
}
export function assertUnifiedResult(input: unknown): true {
  const { webId, actorId, did, repoInitialized, identityWebId } =
    (input && typeof input === 'object' && !Array.isArray(input) ? input : {}) as LooseRecord;
  if (!isCanonicalHttpsWebId(webId) ||
      typeof actorId !== 'string' || actorId !== webId ||
      typeof did !== 'string' || !/^did:plc:[a-z2-7]{24}$/.test(did) ||
      repoInitialized !== true ||
      identityWebId != null && identityWebId !== webId) {
    throw Object.assign(
      new Error('UNIFIED_IDENTITY_INCOMPLETE: account has not completed AP/WebID and ATProto provisioning'),
      { code: 'UNIFIED_IDENTITY_INCOMPLETE' }
    );
  }
  return true;
}
