/**
 * DMs on ATProto, the way Bluesky does them: chat.bsky.convo.* calls to the account's PDS, which passes them on
 * to Bluesky's chat service (the `atproto-proxy` header names it, as the Bluesky app does). Messages live on that
 * chat service, not in the repository.
 *
 * Like the MLS client, this never picks a network path itself: `fetchImpl` carries the account's session.
 */
export const BSKY_CHAT_PROXY = 'did:web:api.bsky.chat#bsky_chat';
const NSID_RE = /^chat\.bsky\.convo\.[a-zA-Z]{1,64}$/;
const MAX_TEXT_GRAPHEMES = 1000;
/** A DID, never a handle: a handle can be re-pointed or look like someone else's, a DID names one account. */
const DID_RE = /^did:(?:plc:[a-z2-7]{24}|web:[a-zA-Z0-9.-]+(?:%3A[0-9]+)?)$/;

export function isDid(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 2048 && DID_RE.test(value);
}

export interface BskyChatOptions {
  /** The PDS origin, e.g. https://pds.example. */
  service: string;
  /** A fetch that adds the account's Authorization header. */
  fetchImpl: typeof fetch;
  proxy?: string;
  /** The account's own DID: a conversation must hold exactly the people asked for plus this account. */
  did: string;
}

export interface BskyChatMember {
  did: string;
  handle?: string;
  displayName?: string;
  avatar?: string;
}

export interface BskyChatMessage {
  id: string;
  rev: string;
  text?: string;
  sender: { did: string };
  sentAt: string;
  $type?: string;
}

export interface BskyConvo {
  id: string;
  rev: string;
  members: BskyChatMember[];
  lastMessage?: BskyChatMessage | { $type: string; id?: string; sentAt?: string };
  muted: boolean;
  unreadCount: number;
  status?: string;
}

export class BskyChatError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'BskyChatError';
    this.status = status;
  }
}

/** Thrown when a conversation's members are not the people the sender asked for or was shown. Nothing was sent. */
export class BskyChatMembersError extends Error {
  readonly members: string[];
  constructor(message: string, members: string[]) {
    super(message);
    this.name = 'BskyChatMembersError';
    this.members = members;
  }
}

export class BskyChatClient {
  #service: string;
  #fetch: typeof fetch;
  #proxy: string;
  #did: string;

  constructor(options: BskyChatOptions) {
    const url = new URL(options.service);
    if (url.protocol !== 'https:') throw new Error('service must be https');
    this.#service = url.origin;
    this.#fetch = options.fetchImpl;
    this.#proxy = options.proxy ?? BSKY_CHAT_PROXY;
    if (!isDid(options.did)) throw new Error("did must be the account's DID");
    this.#did = options.did;
  }

  /** Compares a conversation's members with the people expected (the account itself may be left out). */
  #checkMembers(convo: BskyConvo | undefined, expected: string[]): BskyConvo {
    const members = Array.isArray(convo?.members) ? convo.members.map(m => m?.did).filter(isDid) : [];
    if (!convo || members.length !== (convo.members ?? []).length) {
      throw new BskyChatMembersError('the chat service returned members that are not DIDs', members);
    }
    const want = new Set(expected);
    const got = new Set(members);
    const missing = [...want].filter(d => !got.has(d) && d !== this.#did);
    const extra = [...got].filter(d => !want.has(d));
    if (missing.length || extra.some(d => d !== this.#did)) {
      throw new BskyChatMembersError('the people in this conversation are not the ones expected', members);
    }
    return convo;
  }

  async #call<T>(
    nsid: string,
    init: { query?: Record<string, string | string[] | undefined>; body?: unknown }
  ): Promise<T> {
    if (!NSID_RE.test(nsid)) throw new Error(`not a chat method: ${nsid}`);
    const url = new URL(`/xrpc/${nsid}`, this.#service);
    for (const [key, value] of Object.entries(init.query ?? {})) {
      if (value === undefined) continue;
      for (const v of Array.isArray(value) ? value : [value]) url.searchParams.append(key, v);
    }
    const headers: Record<string, string> = { accept: 'application/json', 'atproto-proxy': this.#proxy };
    const request: RequestInit = { method: init.body === undefined ? 'GET' : 'POST', headers };
    if (init.body !== undefined) {
      headers['content-type'] = 'application/json';
      request.body = JSON.stringify(init.body);
    }
    const res = await this.#fetch(url.toString(), request);
    const text = await res.text();
    let json: unknown = undefined;
    try {
      json = text ? JSON.parse(text) : undefined;
    } catch {
      json = undefined;
    }
    if (!res.ok) {
      const message = (json as { message?: string; error?: string } | undefined)?.message ?? `${nsid} failed`;
      throw new BskyChatError(message, res.status);
    }
    return json as T;
  }

  listConvos(params: { limit?: number; cursor?: string } = {}) {
    return this.#call<{ convos: BskyConvo[]; cursor?: string }>('chat.bsky.convo.listConvos', {
      query: {
        limit: params.limit ? String(Math.min(Math.max(params.limit, 1), 100)) : undefined,
        cursor: params.cursor
      }
    });
  }

  /**
   * The conversation with exactly these people, by DID (a handle is refused: resolve it, and show the person, first).
   * The answer is checked: a conversation holding anyone else is refused.
   */
  async getConvoForMembers(members: string[]) {
    const unique = [...new Set(members)];
    if (!unique.length || unique.length > 10) throw new Error('1 to 10 members');
    const bad = unique.find(m => !isDid(m));
    if (bad !== undefined) throw new Error(`members must be DIDs, not handles: ${String(bad)}`);
    const res = await this.#call<{ convo: BskyConvo }>('chat.bsky.convo.getConvoForMembers', {
      query: { members: unique }
    });
    return { convo: this.#checkMembers(res?.convo, unique) };
  }

  getConvo(convoId: string) {
    return this.#call<{ convo: BskyConvo }>('chat.bsky.convo.getConvo', { query: { convoId } });
  }

  getMessages(convoId: string, params: { limit?: number; cursor?: string } = {}) {
    return this.#call<{ messages: BskyChatMessage[]; cursor?: string }>('chat.bsky.convo.getMessages', {
      query: {
        convoId,
        limit: params.limit ? String(Math.min(Math.max(params.limit, 1), 100)) : undefined,
        cursor: params.cursor
      }
    });
  }

  /**
   * Sends plain text. `expectedMembers` is who the sender was shown (DIDs; their own may be left out): the
   * conversation is read first and nothing is sent if it holds anyone else. The text goes without facets, so a
   * name in it never links to or notifies anyone.
   */
  async sendMessage(convoId: string, text: string, options: { expectedMembers: string[] }) {
    const graphemes = [...new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(text)].length;
    if (!text.trim() || graphemes > MAX_TEXT_GRAPHEMES)
      throw new Error(`text must be 1 to ${MAX_TEXT_GRAPHEMES} characters`);
    if (!options || !Array.isArray(options.expectedMembers) || !options.expectedMembers.length) {
      throw new Error('sendMessage needs expectedMembers: the people the sender was shown');
    }
    const { convo } = await this.getConvo(convoId);
    this.#checkMembers(convo, options.expectedMembers);
    if (convo.id !== convoId) throw new BskyChatMembersError('the chat service returned another conversation', []);
    return this.#call<BskyChatMessage>('chat.bsky.convo.sendMessage', { body: { convoId, message: { text } } });
  }

  updateRead(convoId: string, messageId?: string) {
    return this.#call<{ convo: BskyConvo }>('chat.bsky.convo.updateRead', { body: { convoId, messageId } });
  }
}
