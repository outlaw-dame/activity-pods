import { createRequire } from 'node:module';

/** A feed entry. */
interface FeedEntry {
  id: string;
  url: string;
  title: string;
  summary?: string;
  publishedAt?: string;
}
/** The fields of an ActivityStreams object or collection the feed reads. */
interface FeedSource {
  id?: unknown;
  url?: unknown;
  name?: unknown;
  summary?: unknown;
  content?: unknown;
  published?: unknown;
  updated?: unknown;
  orderedItems?: unknown;
  items?: unknown;
}
/** The parts of a Moleculer Context the actions and renderFeed use. */
interface SyndicationContext {
  params: { identifier?: unknown; postId?: unknown; domain?: unknown };
  meta: { $responseType?: string; $responseHeaders?: Record<string, string> };
}
/** The parts of the service started(), the actions and the methods use. */
interface SyndicationServiceThis {
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  fetchApDocument: (basePath: string) => Promise<{ payload: FeedSource | null; targetUrl: string }>;
  renderFeed: (ctx: SyndicationContext, format: string, basePath: string) => Promise<string>;
}

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { BASE_URL?: string };

const AP_ACCEPT = 'application/activity+json, application/ld+json, application/json';

const buildBaseOrigin = () => String(CONFIG.BASE_URL || '').replace(/\/$/, '');

const xmlEscape = (value: unknown) =>
  String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');

const extractFirstUrl = (value: unknown): string | null => {
  if (typeof value === 'string' && value.length > 0) return value;

  if (Array.isArray(value)) {
    for (const item of value) {
      const found = extractFirstUrl(item);
      if (found) return found;
    }
    return null;
  }

  if (value && typeof value === 'object') {
    const fromId = extractFirstUrl((value as FeedSource).id);
    if (fromId) return fromId;
    return extractFirstUrl((value as FeedSource).url);
  }

  return null;
};

const toEntries = (payload: FeedSource | null, fallbackUrl: string) => {
  const entries: FeedEntry[] = [];

  const pushEntry = (value: FeedSource | string | null | undefined) => {
    if (typeof value === 'string') {
      entries.push({ id: value, url: value, title: value });
      return;
    }

    if (!value || typeof value !== 'object') return;

    const id = extractFirstUrl(value.id) || extractFirstUrl(value.url);
    if (!id) return;

    const title =
      (typeof value.name === 'string' && value.name.trim().length > 0 && value.name) ||
      (typeof value.summary === 'string' && value.summary.trim().length > 0 && value.summary) ||
      id;

    const summary =
      typeof value.summary === 'string' ? value.summary : typeof value.content === 'string' ? value.content : undefined;

    const publishedAt =
      typeof value.published === 'string'
        ? value.published
        : typeof value.updated === 'string'
          ? value.updated
          : undefined;

    entries.push({
      id,
      url: extractFirstUrl(value.url) || id,
      title,
      summary,
      publishedAt
    });
  };

  if (payload && typeof payload === 'object') {
    const items = payload.orderedItems || payload.items;
    if (Array.isArray(items)) {
      items.slice(0, 20).forEach(pushEntry);
    } else {
      pushEntry(payload);
    }
  }

  if (entries.length === 0) {
    entries.push({
      id: fallbackUrl,
      url: fallbackUrl,
      title: fallbackUrl,
      publishedAt: new Date().toISOString()
    });
  }

  return entries;
};

const toRss = (feedUrl: string, entries: FeedEntry[]) => {
  const now = new Date().toUTCString();
  const itemsXml = entries
    .map(entry => {
      const pubDate = new Date(entry.publishedAt || Date.now()).toUTCString();
      const description = entry.summary ? `<description>${xmlEscape(entry.summary)}</description>` : '';

      return `<item>
  <title>${xmlEscape(entry.title)}</title>
  <link>${xmlEscape(entry.url)}</link>
  <guid>${xmlEscape(entry.id)}</guid>
  <pubDate>${xmlEscape(pubDate)}</pubDate>
  ${description}
</item>`;
    })
    .join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
<channel>
  <title>${xmlEscape(feedUrl)}</title>
  <link>${xmlEscape(feedUrl)}</link>
  <description>Fediverse syndication feed</description>
  <lastBuildDate>${xmlEscape(now)}</lastBuildDate>
${itemsXml}
</channel>
</rss>`;
};

const toAtom = (feedUrl: string, entries: FeedEntry[]) => {
  const updated = entries[0]?.publishedAt || new Date().toISOString();
  const entriesXml = entries
    .map(entry => {
      const entryUpdated = entry.publishedAt || updated;
      const summary = entry.summary ? `<summary>${xmlEscape(entry.summary)}</summary>` : '';
      return `<entry>
  <id>${xmlEscape(entry.id)}</id>
  <title>${xmlEscape(entry.title)}</title>
  <link href="${xmlEscape(entry.url)}" />
  <updated>${xmlEscape(entryUpdated)}</updated>
  ${summary}
</entry>`;
    })
    .join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${xmlEscape(feedUrl)}</id>
  <title>${xmlEscape(feedUrl)}</title>
  <updated>${xmlEscape(updated)}</updated>
  <link rel="self" href="${xmlEscape(feedUrl)}" />
${entriesXml}
</feed>`;
};

export const SyndicationApiService = {
  name: 'syndication-api',
  dependencies: ['api'],

  async started(this: SyndicationServiceThis) {
    await this.broker.call('api.addRoute', {
      route: {
        name: 'syndication-users',
        path: '/users',
        aliases: {
          'GET /:identifier.rss': 'syndication-api.userRss',
          'GET /:identifier.atom': 'syndication-api.userAtom',
          'GET /:identifier/outbox.rss': 'syndication-api.userOutboxRss',
          'GET /:identifier/outbox.atom': 'syndication-api.userOutboxAtom'
        }
      }
    });

    await this.broker.call('api.addRoute', {
      route: {
        name: 'syndication-posts',
        path: '/posts',
        aliases: {
          'GET /:postId.rss': 'syndication-api.postRss',
          'GET /:postId.atom': 'syndication-api.postAtom'
        }
      }
    });

    await this.broker.call('api.addRoute', {
      route: {
        name: 'syndication-handles',
        path: '/@',
        aliases: {
          'GET /:identifier.rss': 'syndication-api.handleRss',
          'GET /:identifier.atom': 'syndication-api.handleAtom',
          'GET /:identifier@:domain.rss': 'syndication-api.mirroredHandleRss',
          'GET /:identifier@:domain.atom': 'syndication-api.mirroredHandleAtom'
        }
      }
    });
  },

  actions: {
    async userRss(this: SyndicationServiceThis, ctx: SyndicationContext) {
      return this.renderFeed(ctx, 'rss', `/users/${encodeURIComponent(String(ctx.params.identifier))}`);
    },
    async userAtom(this: SyndicationServiceThis, ctx: SyndicationContext) {
      return this.renderFeed(ctx, 'atom', `/users/${encodeURIComponent(String(ctx.params.identifier))}`);
    },
    async userOutboxRss(this: SyndicationServiceThis, ctx: SyndicationContext) {
      return this.renderFeed(ctx, 'rss', `/users/${encodeURIComponent(String(ctx.params.identifier))}/outbox`);
    },
    async userOutboxAtom(this: SyndicationServiceThis, ctx: SyndicationContext) {
      return this.renderFeed(ctx, 'atom', `/users/${encodeURIComponent(String(ctx.params.identifier))}/outbox`);
    },
    async postRss(this: SyndicationServiceThis, ctx: SyndicationContext) {
      return this.renderFeed(ctx, 'rss', `/posts/${encodeURIComponent(String(ctx.params.postId))}`);
    },
    async postAtom(this: SyndicationServiceThis, ctx: SyndicationContext) {
      return this.renderFeed(ctx, 'atom', `/posts/${encodeURIComponent(String(ctx.params.postId))}`);
    },
    async handleRss(this: SyndicationServiceThis, ctx: SyndicationContext) {
      return this.renderFeed(ctx, 'rss', `/@${encodeURIComponent(String(ctx.params.identifier))}`);
    },
    async handleAtom(this: SyndicationServiceThis, ctx: SyndicationContext) {
      return this.renderFeed(ctx, 'atom', `/@${encodeURIComponent(String(ctx.params.identifier))}`);
    },
    async mirroredHandleRss(this: SyndicationServiceThis, ctx: SyndicationContext) {
      const identifier = encodeURIComponent(String(ctx.params.identifier));
      const domain = encodeURIComponent(String(ctx.params.domain));
      return this.renderFeed(ctx, 'rss', `/@${identifier}@${domain}`);
    },
    async mirroredHandleAtom(this: SyndicationServiceThis, ctx: SyndicationContext) {
      const identifier = encodeURIComponent(String(ctx.params.identifier));
      const domain = encodeURIComponent(String(ctx.params.domain));
      return this.renderFeed(ctx, 'atom', `/@${identifier}@${domain}`);
    }
  },

  methods: {
    async fetchApDocument(basePath: string) {
      const targetUrl = `${buildBaseOrigin()}${basePath}`;
      try {
        const response = await fetch(targetUrl, {
          method: 'GET',
          headers: {
            Accept: AP_ACCEPT
          }
        });

        if (!response.ok) {
          return { payload: null, targetUrl };
        }

        const payload = await response.json().catch(() => null);
        return { payload, targetUrl };
      } catch (_error) {
        return { payload: null, targetUrl };
      }
    },

    async renderFeed(this: SyndicationServiceThis, ctx: SyndicationContext, format: string, basePath: string) {
      const { payload, targetUrl } = await this.fetchApDocument(basePath);
      const entries = toEntries(payload, targetUrl);
      const xml = format === 'rss' ? toRss(targetUrl, entries) : toAtom(targetUrl, entries);

      ctx.meta.$responseType =
        format === 'rss' ? 'application/rss+xml; charset=utf-8' : 'application/atom+xml; charset=utf-8';
      ctx.meta.$responseHeaders = {
        'cache-control': 'public, max-age=120'
      };

      return xml;
    }
  }
};

// Moleculer's service loader reads the default export.
export default SyndicationApiService;
