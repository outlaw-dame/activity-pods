/**
 * Which fediverse servers show stories, from their NodeInfo, and how this one says that it does.
 *
 * Only these get the notice of a new story: Mastodon and most others would drop it unread. They are Pixelfed's
 * servers, and any that says so itself: its NodeInfo links to the server's own Application actor, whose `implements`
 * names what it can do (FEP-844e). Each server is asked once a day.
 */
import type { RemoteFetchResult } from './sidecar-remote-fetch.mts';

type Fetch = (request: { url: string; accept: string }) => Promise<RemoteFetchResult>;

export const APPLICATION_REL = 'https://www.w3.org/ns/activitystreams#Application';
/** Pixelfed's form of a story, by the name of its type there. */
const STORIES = { name: 'Pixelfed Stories', href: 'https://pixelfed.org/ns#Story' };

export function storyServerActor(id: string, inbox: string): Record<string, unknown> {
  return {
    '@context': ['https://www.w3.org/ns/activitystreams', 'https://w3id.org/fep/844e'],
    id,
    url: id,
    type: 'Application',
    name: 'ActivityPods',
    inbox,
    implements: [STORIES]
  };
}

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
    const shows = await this.ask(host).catch(() => null);
    if (this.known.size >= MAX_SERVERS) this.known.delete(this.known.keys().next().value as string);
    this.known.delete(host);
    this.known.set(host, { shows: shows === true, until: Date.now() + (shows === null ? UNKNOWN_MS : KNOWN_MS) });
    return shows === true;
  }

  /** null when it didn't say. */
  private async ask(host: string): Promise<boolean | null> {
    const index = bodyOf(await this.fetch({ url: `https://${host}/.well-known/nodeinfo`, accept: ACCEPT }));
    const links = (Array.isArray(index?.links) ? index.links : []) as { rel?: unknown; href?: unknown }[];
    /** Its own word about itself: a document on another host says nothing about this one. */
    const documentOf = (wanted: (rel: string) => boolean) =>
      links
        .filter(link => typeof link?.rel === 'string' && wanted(link.rel))
        .sort((a, b) => String(b.rel).localeCompare(String(a.rel)))
        .map(link => (typeof link.href === 'string' && URL.canParse(link.href) ? new URL(link.href) : null))
        .find(url => url?.protocol === 'https:' && url.host === host)?.href;
    const nodeinfo = documentOf(rel => /\/ns\/schema\/[12]\.\d$/u.test(rel));
    const { name } = ((nodeinfo ? bodyOf(await this.fetch({ url: nodeinfo, accept: ACCEPT })) : null)?.software ??
      {}) as {
      name?: unknown;
    };
    if (typeof name === 'string' && STORY_SOFTWARE.has(name.toLowerCase())) return true;
    const application = documentOf(rel => rel === APPLICATION_REL);
    if (!application) return typeof name === 'string' ? false : null;
    const actor = bodyOf(await this.fetch({ url: application, accept: 'application/activity+json' }));
    if (!actor) return null;
    return (
      actor.id === application &&
      [actor.implements].flat().some(one => (one as { href?: unknown } | null | undefined)?.href === STORIES.href)
    );
  }
}
