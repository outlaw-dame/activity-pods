/**
 * ActivityPods Media Pipeline Emitter
 *
 * Staged Moleculer service for the ActivityPods backend. It listens for local
 * file-resource creation events and forwards eligible media resources to the
 * media-pipeline-sidecar ingress endpoint.
 *
 * This keeps media processing off the request path while preserving a simple
 * "pod owns canonical blob, sidecar owns derivatives and analysis" boundary.
 */

import Redis from 'ioredis';
import { readMediaPrivacySettings } from '../utils/media-privacy-settings.mts';
import { MediaIngestRetryQueue } from '../utils/media-ingest-retry.mts';
import type { RetryRedis } from '../utils/media-ingest-retry.mts';

/** A JSON-LD resource, as the LDP events and ldp.resource.get give it. */
type MediaResource = Record<string, unknown>;
/** An error, with the retryable flag sendIngest sets. */
type IngestError = (Error & { retryable?: boolean }) | null | undefined;
/** What forwardIfEligible takes. */
interface ForwardRequest {
  eventName: string;
  resourceUri: unknown;
  resource: unknown;
  webId?: unknown;
  dataset?: unknown;
  visibility?: string;
}
/** The parts of a Moleculer Context the event handlers and the actions use. */
interface MediaPipelineContext {
  params: { resourceUri: string; newData?: unknown; webId?: unknown; dataset?: unknown };
  meta?: { webId?: unknown; dataset?: unknown };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the lifecycle handlers, the event handlers, the actions and the methods use. */
interface MediaPipelineEmitterServiceThis {
  settings: {
    enabled: boolean;
    includeUpdates: boolean;
    mediaPipelineIngressUrl: string;
    mediaPipelineToken: string;
    requestTimeoutMs: number;
    retries: number;
    retryRedisUrl: string;
    retryIntervalMs: number;
  };
  logger: {
    info: (message: string, detail?: unknown) => void;
    warn: (message: string, detail?: Record<string, unknown>) => void;
    error: (message: string, detail: Record<string, unknown>) => void;
    debug: (message: string, detail: Record<string, unknown>) => void;
  };
  retryRedis?: Redis | null;
  retryQueue?: MediaIngestRetryQueue | null;
  retryTimer?: ReturnType<typeof setInterval>;
  retryRunning?: boolean;
  forwardIfEligible: (request: ForwardRequest) => Promise<boolean>;
  sendIngest: (body: string) => Promise<void>;
  retryDeferredIngests: () => Promise<void>;
  retryWithBackoff: (fn: () => Promise<unknown>) => Promise<void>;
}

const SEMAPPS_FILE_TYPES = new Set([
  'semapps:File',
  'http://semapps.org/ns/core#File',
  'https://semapps.org/ns/core#File'
]);

export const MediaPipelineEmitterService = {
  name: 'media-pipeline-emitter',

  settings: {
    enabled: process.env.MEDIA_PIPELINE_ENABLED !== 'false',
    includeUpdates: process.env.MEDIA_PIPELINE_INCLUDE_UPDATES === 'true',
    mediaPipelineIngressUrl:
      process.env.MEDIA_PIPELINE_INGRESS_URL || 'http://media-pipeline-sidecar:8090/internal/media/ingest',
    mediaPipelineToken: process.env.MEDIA_PIPELINE_TOKEN || '',
    requestTimeoutMs: Number(process.env.MEDIA_PIPELINE_TIMEOUT_MS) || 5000,
    retries: Number(process.env.MEDIA_PIPELINE_RETRIES) || 3,
    // Where ingests that failed wait for another try (utils/media-ingest-retry.mts).
    // Without Redis, a failed ingest is only logged, as before.
    retryRedisUrl: process.env.MEDIA_PIPELINE_RETRY_REDIS_URL || process.env.SEMAPPS_REDIS_CACHE_URL || '',
    retryIntervalMs: Number(process.env.MEDIA_PIPELINE_RETRY_INTERVAL_MS) || 30_000
  },

  async started(this: MediaPipelineEmitterServiceThis) {
    if (!this.settings.enabled) {
      this.logger.info('[MediaPipelineEmitter] Disabled by MEDIA_PIPELINE_ENABLED=false');
      return;
    }

    if (!this.settings.mediaPipelineToken) {
      this.logger.warn('[MediaPipelineEmitter] MEDIA_PIPELINE_TOKEN is not set; media ingest calls will be skipped');
    }

    if (this.settings.retryRedisUrl && this.settings.mediaPipelineToken) {
      try {
        this.retryRedis = new Redis(this.settings.retryRedisUrl, { lazyConnect: true, maxRetriesPerRequest: 2 });
        // eslint-disable-next-line @typescript-eslint/no-empty-function -- connection errors surface through connect()
        this.retryRedis.on('error', () => {});
        await this.retryRedis.connect();
        this.retryQueue = new MediaIngestRetryQueue(this.retryRedis as unknown as RetryRedis);
        this.retryTimer = setInterval(() => this.retryDeferredIngests(), this.settings.retryIntervalMs);
        this.retryTimer.unref?.();
      } catch (error) {
        this.logger.warn('[MediaPipelineEmitter] Retry queue unavailable; failed ingests will only be logged', {
          error: (error as IngestError)?.message || String(error)
        });
        this.retryRedis?.disconnect();
        this.retryRedis = null;
        this.retryQueue = null;
      }
    }

    this.logger.info('[MediaPipelineEmitter] Ready', {
      includeUpdates: this.settings.includeUpdates,
      mediaPipelineIngressUrl: this.settings.mediaPipelineIngressUrl
    });
  },

  async stopped(this: MediaPipelineEmitterServiceThis) {
    if (this.retryTimer) clearInterval(this.retryTimer);
    if (this.retryRedis) await this.retryRedis.quit().catch(() => (this.retryRedis as Redis).disconnect());
  },

  events: {
    'ldp.resource.created': {
      async handler(this: MediaPipelineEmitterServiceThis, ctx: MediaPipelineContext) {
        if (!this.settings.enabled) {
          return;
        }

        await this.forwardIfEligible({
          eventName: 'ldp.resource.created',
          resourceUri: ctx.params?.resourceUri,
          resource: ctx.params?.newData,
          webId: ctx.params?.webId || ctx.meta?.webId || null,
          dataset: ctx.params?.dataset || ctx.meta?.dataset || null
        });
      }
    },

    'ldp.resource.updated': {
      async handler(this: MediaPipelineEmitterServiceThis, ctx: MediaPipelineContext) {
        if (!this.settings.enabled || !this.settings.includeUpdates) {
          return;
        }

        await this.forwardIfEligible({
          eventName: 'ldp.resource.updated',
          resourceUri: ctx.params?.resourceUri,
          resource: ctx.params?.newData,
          webId: ctx.params?.webId || ctx.meta?.webId || null,
          dataset: ctx.params?.dataset || ctx.meta?.dataset || null
        });
      }
    }
  },

  actions: {
    /** Whether this pod sends media to the pipeline at all (enabled, with a token). */
    isActive: {
      visibility: 'public',
      handler(this: MediaPipelineEmitterServiceThis) {
        return Boolean(this.settings.enabled && this.settings.mediaPipelineToken);
      }
    },

    /**
     * Re-submits a file with visibility "public" once a public post attaches
     * it, so the sidecar stores it in the public tier (CDN, immutable cache).
     * Identical bytes keep the same public keys; nothing is re-uploaded twice.
     */
    promote: {
      visibility: 'public',
      params: {
        resourceUri: { type: 'string' }
      },
      async handler(this: MediaPipelineEmitterServiceThis, ctx: MediaPipelineContext) {
        if (!this.settings.enabled) return { queued: false, reason: 'disabled' };
        const resourceUri = ctx.params.resourceUri;
        const resource = await ctx.call('ldp.resource.get', {
          resourceUri,
          accept: 'application/ld+json',
          webId: 'system'
        });
        const queued = await this.forwardIfEligible({
          eventName: 'media.promote',
          resourceUri,
          resource,
          visibility: 'public'
        });
        return { queued };
      }
    }
  },

  methods: {
    async forwardIfEligible(
      this: MediaPipelineEmitterServiceThis,
      { eventName, resourceUri, resource, webId, dataset, visibility }: ForwardRequest
    ) {
      const normalizedResourceUri = normalizeAbsoluteUrl(resourceUri);
      if (!normalizedResourceUri || !isEligibleMediaResource(normalizedResourceUri, resource)) {
        return false;
      }

      if (!this.settings.mediaPipelineToken) {
        return false;
      }

      // A new upload is private unless the pod is configured to keep the old
      // world-readable default; a public post later promotes it.
      const effectiveVisibility =
        visibility || (readMediaPrivacySettings().uploadsPublicByDefault ? 'public' : 'private');

      const ownerId = extractOwnerId({ resource, webId, dataset, resourceUri: normalizedResourceUri });
      const alt = extractFirstString(resource, ['alt', 'name', 'title']);
      const contentWarning = extractFirstString(resource, ['contentWarning', 'summary']);
      const isSensitive = extractBoolean(resource, ['isSensitive', 'sensitive']);

      const body = JSON.stringify({
        sourceUrl: normalizedResourceUri,
        ownerId,
        sourceResolver: 'activitypods-file',
        alt: alt || undefined,
        contentWarning: contentWarning || undefined,
        isSensitive,
        visibility: effectiveVisibility
      });

      try {
        await this.retryWithBackoff(() => this.sendIngest(body));
        this.logger.debug('[MediaPipelineEmitter] Queued media ingest', {
          eventName,
          resourceUri: normalizedResourceUri,
          ownerId,
          visibility: effectiveVisibility
        });
      } catch (error) {
        const deferred =
          (error as IngestError)?.retryable !== false && this.retryQueue
            ? await this.retryQueue.defer(body).catch(() => false)
            : false;
        this.logger.error('[MediaPipelineEmitter] Failed to enqueue media resource', {
          eventName,
          resourceUri: normalizedResourceUri,
          ownerId,
          willRetry: deferred,
          error: (error as IngestError)?.message || String(error)
        });
        return false;
      }
      return true;
    },

    /** One POST to the pipeline's ingress; throws with `retryable` on failure. */
    async sendIngest(this: MediaPipelineEmitterServiceThis, body: string) {
      const response = await fetch(this.settings.mediaPipelineIngressUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${this.settings.mediaPipelineToken}`
        },
        body,
        signal: AbortSignal.timeout(this.settings.requestTimeoutMs)
      });
      if (response.ok) return;
      const error: Error & { retryable?: boolean } = new Error(
        `Media pipeline ingress returned HTTP ${response.status}`
      );
      error.retryable = response.status === 429 || response.status >= 500;
      throw error;
    },

    async retryDeferredIngests(this: MediaPipelineEmitterServiceThis) {
      if (!this.retryQueue || this.retryRunning) return;
      this.retryRunning = true;
      try {
        const result = await this.retryQueue.runDue(body => this.sendIngest(body as string));
        if (result.sent || result.dropped) this.logger.info('[MediaPipelineEmitter] Retried deferred ingests', result);
      } catch (error) {
        this.logger.warn('[MediaPipelineEmitter] Deferred ingest retry failed', {
          error: (error as IngestError)?.message || String(error)
        });
      } finally {
        this.retryRunning = false;
      }
    },

    async retryWithBackoff(this: MediaPipelineEmitterServiceThis, fn: () => Promise<unknown>) {
      const maxRetries = Math.max(0, this.settings.retries - 1);

      for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
        try {
          await fn();
          return;
        } catch (error) {
          const retryable = (error as IngestError)?.retryable !== false;
          if (!retryable || attempt >= maxRetries) {
            throw error;
          }

          const capMs = 10_000;
          const baseDelayMs = 250;
          const maxDelayMs = Math.min(capMs, baseDelayMs * 2 ** attempt);
          const delayMs = Math.floor(Math.random() * Math.max(1, maxDelayMs));
          await sleep(delayMs);
        }
      }
    }
  }
};

function isEligibleMediaResource(resourceUri: string, resource: unknown) {
  if (!resource || typeof resource !== 'object' || Array.isArray(resource)) {
    return false;
  }

  const mimeType = extractMimeType(resource as MediaResource);
  if (mimeType && !isSupportedMediaMime(mimeType)) {
    return false;
  }
  // A video's captions: a text file on the Pod, which the pipeline has nothing to do for.
  if (normalizeMimeType(extractFirstString(resource, ['semapps:mimeType'])) === 'text/vtt') {
    return false;
  }

  const types = normalizeTypes(resource as MediaResource);
  if (types.some(type => SEMAPPS_FILE_TYPES.has(type))) {
    return true;
  }

  try {
    const parsed = new URL(resourceUri);
    return /\/files(?:\/|$)/.test(parsed.pathname);
  } catch {
    return false;
  }
}

function extractOwnerId({
  resource,
  webId,
  dataset,
  resourceUri
}: {
  resource: unknown;
  webId: unknown;
  dataset: unknown;
  resourceUri: string;
}) {
  const attributedTo = extractFirstString(resource, ['attributedTo', 'owner', 'creator']);
  return attributedTo || webId || dataset || resourceUri;
}

function extractMimeType(resource: unknown) {
  return normalizeMimeType(extractFirstString(resource, ['mediaType', 'dcat:mediaType', 'dc:format', 'mimeType']));
}

function isSupportedMediaMime(mimeType: string) {
  return mimeType.startsWith('image/') || mimeType.startsWith('video/') || mimeType.startsWith('audio/');
}

function normalizeTypes(resource: MediaResource | null | undefined) {
  const raw = resource?.type ?? resource?.['@type'];
  const values = Array.isArray(raw) ? raw : raw ? [raw] : [];
  return values.map(value => (typeof value === 'string' ? value.trim() : '')).filter(Boolean);
}

function extractFirstString(resource: unknown, keys: string[]) {
  for (const key of keys) {
    const raw = (resource as MediaResource | null | undefined)?.[key];
    const value = extractStringValue(raw);
    if (value) {
      return value;
    }
  }
  return '';
}

function extractStringValue(value: unknown): string {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed || '';
  }

  if (Array.isArray(value)) {
    for (const item of value) {
      const normalized = extractStringValue(item);
      if (normalized) {
        return normalized;
      }
    }
  }

  return '';
}

function extractBoolean(resource: unknown, keys: string[]) {
  for (const key of keys) {
    const raw = (resource as MediaResource | null | undefined)?.[key];
    if (typeof raw === 'boolean') {
      return raw;
    }
    if (typeof raw === 'string') {
      const normalized = raw.trim().toLowerCase();
      if (normalized === 'true') return true;
      if (normalized === 'false') return false;
    }
  }
  return undefined;
}

function normalizeAbsoluteUrl(value: unknown) {
  if (typeof value !== 'string' || !value.trim()) {
    return null;
  }

  try {
    const parsed = new URL(value.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function normalizeMimeType(value: string) {
  if (!value) {
    return '';
  }
  return (value.split(';')[0] as string).trim().toLowerCase();
}

function sleep(ms: number) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// Moleculer's service loader reads the default export.
export default MediaPipelineEmitterService;
