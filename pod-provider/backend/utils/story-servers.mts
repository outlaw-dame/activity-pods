/**
 * Which fediverse servers show stories, from their NodeInfo.
 *
 * Only these get the notice of a new story: Mastodon and most others would drop it unread. Today that is Pixelfed,
 * the one server software that takes stories from elsewhere. Each server is asked once a day.
 */
import type { RemoteFetchResult } from './sidecar-remote-fetch.mts';

type Fetch = (request: { url: string; accept: string }) => Promise<RemoteFetchResult>;

const STORY_SOFTWARE = new Set(['pixelfed']);
const KNOWN_MS = 24 * 60 * 60 * 1000;
/** A server that didn't say is asked again sooner. */
const UNKNOWN_MS = 60 * 60 * 1000;
const MAX_SERVERS = 20_000;
const AT_ONCE = 10;
const ACCEPT = 'application/json';

const bodyOf = (result: RemoteFetchResult): Record<string, unknown> | null =>
  result.ok && result.body && typeof result.body === 'object' && !Array.isArray(result.body)
    ? (result.body as Record<string, unknown>)
    : null;

export class StoryServers {
  fetch: Fetch;
  known = new Map<string, { shows: boolean; until: number }>();

  constructor(fetch: Fetch) {
    this.fetch = fetch;
  }

  /** The hosts among these that show stories. */
  async among(hosts: string[]): Promise<Set<string>> {
    const showing = new Set<string>();
    const waiting = [...new Set(hosts)];
    const work = async () => {
      for (let host = waiting.pop(); host !== undefined; host = waiting.pop()) {
        if (await this.shows(host)) showing.add(host);
      }
    };
    await Promise.all(Array.from({ length: AT_ONCE }, work));
    return showing;
  }

  private async shows(host: string): Promise<boolean> {
    const known = this.known.get(host);
    if (known && known.until > Date.now()) return known.shows;
    const software = await this.software(host).catch(() => null);
    const shows = software !== null && STORY_SOFTWARE.has(software);
    if (this.known.size >= MAX_SERVERS) this.known.delete(this.known.keys().next().value as string);
    this.known.delete(host);
    this.known.set(host, { shows, until: Date.now() + (software === null ? UNKNOWN_MS : KNOWN_MS) });
    return shows;
  }

  private async software(host: string): Promise<string | null> {
    const index = bodyOf(await this.fetch({ url: `https://${host}/.well-known/nodeinfo`, accept: ACCEPT }));
    const links = (Array.isArray(index?.links) ? index.links : []) as { rel?: unknown; href?: unknown }[];
    const found = links
      .filter(link => typeof link?.rel === 'string' && /\/ns\/schema\/[12]\.\d$/u.test(link.rel))
      .sort((a, b) => String(b.rel).localeCompare(String(a.rel)))
      .map(link => (typeof link.href === 'string' && URL.canParse(link.href) ? new URL(link.href) : null))
      // Its own word about itself: a document on another host says nothing about this one.
      .find(url => url?.protocol === 'https:' && url.host === host);
    if (!found) return null;
    const { name } = (bodyOf(await this.fetch({ url: found.href, accept: ACCEPT }))?.software ?? {}) as {
      name?: unknown;
    };
    return typeof name === 'string' ? name.toLowerCase() : null;
  }
}
