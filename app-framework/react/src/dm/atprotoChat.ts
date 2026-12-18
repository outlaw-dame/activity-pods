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

export interface BskyChatOptions {
  /** The PDS origin, e.g. https://pds.example. */
  service: string;
  /** A fetch that adds the account's Authorization header. */
  fetchImpl: typeof fetch;
  proxy?: string;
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

export class BskyChatClient {
  #service: string;
  #fetch: typeof fetch;
  #proxy: string;

  constructor(options: BskyChatOptions) {
    const url = new URL(options.service);
    if (url.protocol !== 'https:') throw new Error('service must be https');
    this.#service = url.origin;
    this.#fetch = options.fetchImpl;
    this.#proxy = options.proxy ?? BSKY_CHAT_PROXY;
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

  getConvoForMembers(members: string[]) {
    if (!members.length || members.length > 10) throw new Error('1 to 10 members');
    return this.#call<{ convo: BskyConvo }>('chat.bsky.convo.getConvoForMembers', { query: { members } });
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

  sendMessage(convoId: string, text: string) {
    const graphemes = [...new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(text)].length;
    if (!text.trim() || graphemes > MAX_TEXT_GRAPHEMES)
      throw new Error(`text must be 1 to ${MAX_TEXT_GRAPHEMES} characters`);
    return this.#call<BskyChatMessage>('chat.bsky.convo.sendMessage', { body: { convoId, message: { text } } });
  }

  updateRead(convoId: string, messageId?: string) {
    return this.#call<{ convo: BskyConvo }>('chat.bsky.convo.updateRead', { body: { convoId, messageId } });
  }
}
