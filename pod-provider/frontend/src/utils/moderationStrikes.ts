export type PostTarget = { apObjectId: string } | { atUri: string };

export interface ModerationStrike {
  id: string;
  kind: 'post' | 'space';
  target: { apObjectId?: string; atUri?: string; space?: string };
  reasonType: string;
  reason?: string | null;
  createdAt: string;
  /** What the post said, kept because the post itself is gone. */
  snapshot?: { type?: string; text?: string; published?: string } | null;
  status: 'active' | 'lifted';
  liftedAt?: string;
  appeal?: {
    /** Only moderators get the text back. */
    text?: string;
    at: string;
    decision?: 'upheld' | 'rejected';
    decidedAt?: string;
    note?: string | null;
  };
}

/** What a moderator sees of a strike. */
export interface ProviderStrike extends ModerationStrike {
  /** The account here whose post or space it was; null for an account on another server. */
  authorWebId?: string | null;
  /** The part of the takedown that failed. */
  incomplete?: string;
}

/** What the author or the space's owner sees of a strike. */
export interface OwnStrike extends ModerationStrike {
  appealOpen: boolean;
  appealUntil?: string;
}

export const REASON_TYPES = [
  'spam',
  'harassment',
  'abuse',
  'impersonation',
  'copyright',
  'illegal',
  'safety',
  'other'
] as const;

export type TypedTarget =
  | { target: PostTarget }
  /** A bsky.app link by handle: the account's DID has to be looked up first. */
  | { handle: string; collection: string; rkey: string }
  | { error: 'invalid' | 'web_page' };

/**
 * The post an address stands for. The server takes a post down by its own id, so the address of a web page showing it
 * is turned into the id where that is certain, and refused where it isn't: taking down a page's address would remove
 * nothing and still report success.
 */
export const parsePostAddress = (typed: string): TypedTarget => {
  const value = typed.trim();
  if (/^at:(\/\/|space\/)\S+$/.test(value)) return { target: { atUri: value } };
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return { error: 'invalid' };
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return { error: 'invalid' };
  if (url.hostname === 'bsky.app') {
    const [, account, rkey] = /^\/profile\/([^/]+)\/post\/([^/]+)\/?$/.exec(url.pathname) ?? [];
    if (!account || !rkey) return { error: 'web_page' };
    const collection = 'app.bsky.feed.post';
    return account.startsWith('did:')
      ? { target: { atUri: `at://${account}/${collection}/${rkey}` } }
      : { handle: account, collection, rkey };
  }
  // Mastodon and others show a post at /@name/…, which is not its id.
  if (/^\/@[^/]+\/./.test(url.pathname)) return { error: 'web_page' };
  return { target: { apObjectId: value } };
};

/** The address of a space, or null. */
export const parseSpaceAddress = (typed: string): string | null => {
  const value = typed.trim();
  return /^at:space\/did:[^/\s]+\/[^/\s]+\/[^/\s]+$/.test(value) ? value : null;
};

interface ReportedObject {
  subject: {
    kind: string;
    authoritativeProtocol?: string;
    object?: { canonicalObjectId?: string; atUri?: string; activityPubObjectId?: string };
  };
}

/** The post a report is about, by the id the server knows it by; null when the report is about an account. */
export const postOfReport = ({ subject }: ReportedObject): PostTarget | null => {
  const object = subject.kind === 'object' ? subject.object : undefined;
  if (!object) return null;
  const canonical = object.canonicalObjectId ?? '';
  const atUri = object.atUri || (/^at:(\/\/|space\/)/.test(canonical) ? canonical : '');
  const apObjectId = object.activityPubObjectId || (/^https?:\/\//.test(canonical) ? canonical : '');
  if (atUri && (subject.authoritativeProtocol === 'at' || !apObjectId)) return { atUri };
  return apObjectId ? { apObjectId } : null;
};

export const strikeAddress = ({ target }: ModerationStrike): string =>
  target.apObjectId ?? target.atUri ?? target.space ?? '';

/** Where a strike stands, as the key of its text. */
export const strikeState = ({ status, appeal }: ModerationStrike) => {
  if (appeal && !appeal.decision) return 'appealed';
  if (appeal?.decision === 'rejected' && status === 'active') return 'kept';
  return status;
};
