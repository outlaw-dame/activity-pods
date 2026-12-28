/**
 * Stories from other apps and servers, for those here who may see them: Spark's, Flashes' and Grain's on ATProto, and
 * on ActivityPub those that Pixelfed's form carries, which other Pod providers send too.
 *
 *  - ATProto stories are public. Those of the people someone here follows arrive by themselves; anyone else's are read
 *    from their own repo, through the sidecar, when their profile is opened.
 *  - ActivityPub ones went to their author's followers, so only followers get them.
 *  - Files are shown through the media pipeline, so an author's server never learns who watched. The pipeline's copy
 *    goes with the story.
 *  - What an account here posts with another app (Spark, signed in to its own identity) is one of its own stories.
 */
import { sha256OfCid, type AtBlob } from '../lib/stories.mts';
import {
  outsideStoryOf,
  type KeptStory,
  type OutsideStoriesStore,
  type OutsideStory
} from './outside-stories-store.mts';
import { linkKey, LinksUnavailableError, originOf, type RemoteMediaLinks } from './remote-media-links.mts';
import type { People } from './stories-store.mts';

const SIDECAR_TIMEOUT_MS = 8_000;
const FORGET_TIMEOUT_MS = 10_000;
const FORGET_AT_ONCE = 100;
const MAX_INTAKE = 1000;

type Call = <T = unknown>(action: string, params?: Record<string, unknown>) => Promise<T>;

export interface OutsideStoriesOptions {
  store: OutsideStoriesStore;
  call: Call;
  /** Ids of the stories posted here among these, by an ATProto identity: their records come back from the network. */
  postedHere: (did: string, ids: string[]) => Promise<Set<string>>;
  publicUrl: (blob: AtBlob) => Promise<string | null>;
  sidecar: { origin: string; token: string };
  /** `links` null shows files from where they are: the provider turned the proxy off. */
  media: { links: Pick<RemoteMediaLinks, 'linksFor'> | null; pipeline: string; token: string; localOrigins: string[] };
  logger: { warn: (message: string, detail?: Record<string, unknown>) => void };
}

/** A story ready to be shown: its file at an address anyone here may open. */
export type ShownStory = KeptStory & { mediaUrl: string };

const listOf = (value: unknown): unknown[] => (Array.isArray(value) ? value.slice(0, MAX_INTAKE) : []);
const storiesIn = (value: unknown): OutsideStory[] =>
  listOf(value)
    .map(outsideStoryOf)
    .filter(story => story !== null);
const rkeyOf = (uri: string) => uri.slice(uri.lastIndexOf('/') + 1);

export class OutsideStories {
  options: OutsideStoriesOptions;

  constructor(options: OutsideStoriesOptions) {
    this.options = options;
  }

  get store() {
    return this.options.store;
  }

  /** The account here that has this ATProto identity. */
  async localOf(did: string): Promise<string | null> {
    const binding = await this.options.call<{ canonicalAccountId?: unknown } | null>('identitybindings.getByDid', {
      atprotoDid: did
    });
    return typeof binding?.canonicalAccountId === 'string' ? binding.canonicalAccountId : null;
  }

  /** What the sidecar passes on: { stories, gone: [{ author, uri? }] }. Throws when it should send it again. */
  async receive(body: { stories?: unknown; gone?: unknown }): Promise<void> {
    const over: string[] = [];
    for (const entry of listOf(body.gone)) {
      const { author, uri } = (entry ?? {}) as { author?: unknown; uri?: unknown };
      if (typeof author !== 'string' || !author || (uri !== undefined && typeof uri !== 'string')) continue;
      over.push(...(await this.store.remove(author, uri ?? null)));
    }
    await this.store.put(await this.wanted(storiesIn(body.stories)));
    void this.forget(over);
  }

  /** Leaves out what nobody here can see and what was posted here, and gives an account's own its address. */
  private async wanted(stories: OutsideStory[]): Promise<OutsideStory[]> {
    const byAuthor = new Map<string, OutsideStory[]>();
    for (const story of stories) byAuthor.set(story.author, [...(byAuthor.get(story.author) ?? []), story]);
    const kept: OutsideStory[] = [];
    for (const [author, theirs] of byAuthor) {
      if (!theirs[0]!.did) {
        const followers = await this.options.call<unknown[]>('local-follow-index.followersOf', {
          remoteActorUri: author
        });
        if (followers.length > 0) kept.push(...theirs);
        continue;
      }
      const local = await this.localOf(author);
      if (!local) {
        kept.push(...theirs);
        continue;
      }
      const here = await this.options.postedHere(
        author,
        theirs.map(({ uri }) => rkeyOf(uri))
      );
      for (const story of theirs) {
        if (!here.has(rkeyOf(story.uri))) kept.push({ ...story, author: local, media: await this.ownMedia(story) });
      }
    }
    return kept;
  }

  /** A blob of an account here has a public address on our own media server. */
  private async ownMedia({ media, mediaType }: OutsideStory): Promise<string> {
    const $link = new URL(media).searchParams.get('cid') ?? '';
    if (!mediaType || !sha256OfCid($link)) return media;
    return (await this.options.publicUrl({ $type: 'blob', ref: { $link }, mimeType: mediaType, size: 0 })) ?? media;
  }

  async liveOf(of: People, filter?: Parameters<OutsideStoriesStore['liveOf']>[1]): Promise<ShownStory[]> {
    return this.shown(await this.store.liveOf(of, filter));
  }

  /** Someone's own repo says what they have up. What is here already stands when it can't be read. */
  async refresh(did: string): Promise<void> {
    const { origin, token } = this.options.sidecar;
    try {
      const response = await fetch(`${origin}/internal/stories/of`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ did }),
        redirect: 'error',
        signal: AbortSignal.timeout(SIDECAR_TIMEOUT_MS)
      });
      if (!response.ok) throw new Error(`the sidecar answered ${response.status}`);
      const { stories } = (await response.json()) as { stories?: unknown };
      const theirs = storiesIn(stories).filter(story => story.did === did);
      void this.forget(await this.store.replace(did, theirs));
    } catch (error) {
      this.options.logger.warn('[stories] Someone’s stories could not be read from their server', {
        did,
        error: (error as Error).message
      });
    }
  }

  /** With an address for each file. One that has none now is left out rather than shown from its author's server. */
  private async shown(stories: KeptStory[]): Promise<ShownStory[]> {
    const { links, localOrigins } = this.options.media;
    const direct = ({ media }: KeptStory) => !links || localOrigins.includes(originOf(media) ?? '');
    const proxied = stories.filter(story => !direct(story));
    let found = new Map<string, string>();
    if (links && proxied.length > 0) {
      found = await links
        .linksFor(proxied.map(({ media, author }) => ({ url: media, account: author })))
        .catch((error: unknown) => {
          if (error instanceof LinksUnavailableError) return error.links;
          throw error;
        });
    }
    return stories.flatMap(story => {
      const mediaUrl = direct(story) ? story.media : found.get(linkKey(story.media, story.author));
      return mediaUrl ? [{ ...story, mediaUrl }] : [];
    });
  }

  async prune(): Promise<void> {
    await this.forget(await this.store.prune());
  }

  /** These files' stories are over, so the pipeline's copies go. One it doesn't hear of goes when nobody views it. */
  async forget(files: string[]): Promise<void> {
    const { pipeline, token, localOrigins } = this.options.media;
    const urls = [...new Set(files)].filter(url => !localOrigins.includes(originOf(url) ?? ''));
    if (!pipeline || !token) return;
    try {
      for (let start = 0; start < urls.length; start += FORGET_AT_ONCE) {
        const response = await fetch(`${pipeline}/internal/remote-media/forget`, {
          method: 'POST',
          headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
          body: JSON.stringify({ urls: urls.slice(start, start + FORGET_AT_ONCE) }),
          redirect: 'error',
          signal: AbortSignal.timeout(FORGET_TIMEOUT_MS)
        });
        await response.body?.cancel();
        if (!response.ok) throw new Error(`the media pipeline answered ${response.status}`);
      }
    } catch (error) {
      this.options.logger.warn('[stories] Copies of stories that are over stay until nobody has viewed them', {
        error: (error as Error).message
      });
    }
  }
}
