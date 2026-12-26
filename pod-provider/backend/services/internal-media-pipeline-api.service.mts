import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { getDatasetFromUri } from '@semapps/ldp';
import moleculerWeb from 'moleculer-web';
import moleculer from 'moleculer';
import {
  BINDING_KEYS,
  BINDING_PROPERTY,
  readBindingSecret,
  signDeliveryBinding
} from '../utils/media-delivery-binding.mts';
import { isPrivateMediaUrl } from '../utils/media-signing.mts';
import { inferMimeFromUrl } from '../utils/media-attachments.mts';

/**
 * moleculer-web's errors, as the route hook uses them. Its declarations give UnAuthorizedError two parameters;
 * the hook passes a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
/** A JSON-LD document: a file resource, or the metadata written for it. */
type JsonLdDocument = Record<string, unknown>;
/** A media asset the pipeline sends, once normalizeAssetPayload has checked it. */
interface MediaAsset {
  assetId: string;
  ownerId: string;
  canonicalUrl: string;
  mimeType: string;
  [key: string]: unknown;
}
/** The ActivityPub delivery the pipeline chose for an asset. */
interface ActivityPubBinding {
  url: string;
  mediaType: string;
}
/** A safety signal, as normalizeSignals keeps it. */
interface SafetySignal {
  source: string;
  labels: string[];
  confidence?: number;
  raw?: unknown;
}
/** A moderation decision, as normalizeModerationDecision keeps it. */
interface ModerationDecision {
  moduleId: string;
  traceId: string;
  mode: string;
  desiredAction: string;
  appliedAction: string;
  matchedLabels: string[];
  matchedSources: string[];
  markSensitive: boolean;
  confidence?: number;
  reason?: string;
  contentWarning?: string;
}
/** An RDF/JS term, as jsonld.parser.toQuads answers it. */
interface RdfTerm {
  termType: string;
  value: string;
  language?: string;
  datatype: { value: string };
}
/** An RDF/JS quad, as jsonld.parser.toQuads answers it. */
interface RdfQuad {
  subject: RdfTerm;
  predicate: RdfTerm;
  object: RdfTerm;
}
/** The parameters of the actions. */
interface InternalMediaPipelineApiParams {
  sourceUrl?: unknown;
  asset?: Record<string, unknown> | null;
  bindings?: { activitypub?: Record<string, unknown> | null };
  signals?: unknown;
  moderation?: Record<string, unknown> | null;
}
/** The parts of a Moleculer Context the route hook, the actions and the methods use. */
interface InternalMediaPipelineApiContext {
  params?: InternalMediaPipelineApiParams;
  meta: {
    $statusCode?: number;
    $responseType?: string;
    $responseHeaders?: Record<string, string>;
  };
  call: <T = unknown>(action: string, params: object) => Promise<T>;
}
/** The parts of the HTTP request the route hook reads. */
interface InternalMediaPipelineApiRequest {
  headers: { authorization?: string; Authorization?: string };
}
/** The parts of the service the lifecycle handler, the actions and the methods use. */
interface InternalMediaPipelineApiServiceThis {
  settings: {
    auth: { bearerToken: string };
    routePath: string;
    baseUrl: string;
    allowedSourceOrigins: string[];
    uploadsRoot: string;
    maxSourceBytes: number;
  };
  broker: { call: (action: string, params: object) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void };
  parseBearerToken: (authHeader: unknown) => string | null | undefined;
  safeTokenEquals: (expected: unknown, provided: unknown) => boolean;
  normalizeHttpUrl: (value: unknown) => string | null;
  isAllowedSourceOrigin: (sourceUrl: string) => boolean;
  getFileResource: (ctx: InternalMediaPipelineApiContext, resourceUri: string) => Promise<JsonLdDocument>;
  resolveLocalPath: (resource: JsonLdDocument) => string;
  readSniffBytes: (filePath: string, maxBytes: number) => Promise<Buffer>;
  normalizeMimeType: (value: unknown) => string | null | undefined;
  sniffMediaMimeType: (buffer: Buffer) => string | null;
  chooseMediaMimeType: (headerMime: string | null | undefined, sniffedMime: string | null) => string | null;
  normalizeAssetPayload: (asset: Record<string, unknown> | null | undefined) => MediaAsset | null;
  normalizeActivityPubBinding: (binding: Record<string, unknown> | null | undefined) => ActivityPubBinding | null;
  normalizeSignals: (signals: unknown) => SafetySignal[];
  normalizeModerationDecision: (value: Record<string, unknown> | null | undefined) => ModerationDecision | null;
  normalizeSignalLabel: (value: unknown) => string | undefined;
  normalizeSignalRaw: (value: unknown) => unknown;
  resolveCandidateSourceUrls: (asset: MediaAsset) => string[];
  ensureMediaPipelineContext: (resource: JsonLdDocument) => void;
  mergeMediaAsset: (
    existing: JsonLdDocument,
    asset: MediaAsset,
    activityPubBinding: ActivityPubBinding | null,
    mediaPipelineSignals: SafetySignal[],
    moderation: ModerationDecision | null
  ) => JsonLdDocument;
  isGifVideoAsset: (asset: MediaAsset, deliveredMimeType: unknown) => boolean;
  selectPublicPoster: (asset: MediaAsset) => { type: string; url: string; mediaType?: string } | null;
  persistMediaPipelineMetadata: (
    ctx: InternalMediaPipelineApiContext,
    resourceUri: string,
    asset: MediaAsset,
    mediaPipelineSignals: SafetySignal[],
    moderation: ModerationDecision | null
  ) => Promise<void>;
  buildMediaPipelineMetadata: (
    resourceUri: string,
    asset: MediaAsset,
    mediaPipelineSignals: SafetySignal[],
    moderation: ModerationDecision | null
  ) => JsonLdDocument;
  quadToSparql: (quad: RdfQuad) => string;
  rdfTermToSparql: (term: RdfTerm) => string;
  normalizeDuration: (value: unknown) => string | undefined;
}

const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };
const { MoleculerError } = moleculer.Errors;

const JSON_LD = 'application/ld+json';
const AS = 'https://www.w3.org/ns/activitystreams#';
const APODS = 'http://activitypods.org/ns/core#';
const SEMAPPS_FILE_TYPES = new Set([
  'semapps:File',
  'http://semapps.org/ns/core#File',
  'https://semapps.org/ns/core#File'
]);
const SAFETY_SIGNAL_SOURCES = new Set(['google-vision', 'google-video', 'safe-browsing', 'cloudflare-csam']);
const MAX_SIGNAL_COUNT = 8;
const MAX_SIGNAL_LABELS = 16;
const MAX_SIGNAL_LABEL_LENGTH = 64;
const MAX_SIGNAL_RAW_BYTES = 2048;
const MEDIA_PIPELINE_CONTEXT = {
  apods: APODS,
  as: AS,
  xsd: 'http://www.w3.org/2001/XMLSchema#',
  'apods:mediaPipelineSignalsUpdatedAt': { '@type': 'xsd:dateTime' },
  'apods:mediaPipelineModerationUpdatedAt': { '@type': 'xsd:dateTime' },
  'apods:mediaPipelineModerationConfidence': { '@type': 'xsd:double' },
  // Also in the pod's own context (utils/media-jsonld-terms.mts); repeated here
  // so a file read back with any other context still stores it.
  presentation: { '@id': `${APODS}presentation` }
};
// Every spelling a file read back from the store may carry the term under.
const PRESENTATION_KEYS = ['presentation', 'apods:presentation', `${APODS}presentation`];
const MEDIA_PIPELINE_PREDICATES = [
  `${AS}summary`,
  `${AS}sensitive`,
  `${APODS}mediaPipelineSignalsJson`,
  `${APODS}mediaPipelineSignalLabel`,
  `${APODS}mediaPipelineSignalSource`,
  `${APODS}mediaPipelineSignalsUpdatedAt`,
  `${APODS}mediaPipelineModerationModuleId`,
  `${APODS}mediaPipelineModerationTraceId`,
  `${APODS}mediaPipelineModerationMode`,
  `${APODS}mediaPipelineModerationDesiredAction`,
  `${APODS}mediaPipelineModerationAction`,
  `${APODS}mediaPipelineModerationLabel`,
  `${APODS}mediaPipelineModerationSource`,
  `${APODS}mediaPipelineModerationUpdatedAt`,
  `${APODS}mediaPipelineModerationConfidence`,
  `${APODS}mediaPipelineModerationReason`,
  `${APODS}mediaPipelineModerationContentWarning`
];

export const InternalMediaPipelineApiService = {
  name: 'internal-media-pipeline-api',

  dependencies: ['api'],

  settings: {
    auth: {
      bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || ''
    },
    routePath: '/api/internal/media-pipeline',
    baseUrl: String(process.env.SEMAPPS_HOME_URL || process.env.BASE_URL || '').replace(/\/$/, ''),
    allowedSourceOrigins: String(process.env.MEDIA_PIPELINE_ALLOWED_SOURCE_ORIGINS || '')
      .split(',')
      .map(value => value.trim())
      .filter(Boolean),
    uploadsRoot: path.resolve(process.env.MEDIA_PIPELINE_UPLOADS_ROOT || path.join(process.cwd(), 'uploads')),
    maxSourceBytes: Number(process.env.MEDIA_PIPELINE_MAX_SOURCE_BYTES || 100 * 1024 * 1024)
  },

  async started(this: InternalMediaPipelineApiServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;

    if (!bearerToken) {
      this.logger.warn('[InternalMediaPipelineApi] No internal bearer token configured; all requests will be rejected');
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'media-pipeline-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false, limit: '512kb' } },
        onBeforeCall: (ctx: InternalMediaPipelineApiContext, _route: unknown, req: InternalMediaPipelineApiRequest) => {
          const authHeader = (req.headers.authorization || req.headers.Authorization || '').trim();
          const token = this.parseBearerToken(authHeader);
          if (!this.safeTokenEquals(bearerToken, token)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            Pragma: 'no-cache',
            'X-Content-Type-Options': 'nosniff'
          };
        },
        aliases: {
          'POST /resolve-source': 'internal-media-pipeline-api.resolveSource',
          'POST /assets': 'internal-media-pipeline-api.ingestAsset'
        }
      },
      toBottom: false
    });

    this.logger.info('[InternalMediaPipelineApi] Internal routes registered under /api/internal/media-pipeline');
  },

  actions: {
    async resolveSource(this: InternalMediaPipelineApiServiceThis, ctx: InternalMediaPipelineApiContext) {
      const sourceUrl = this.normalizeHttpUrl(ctx.params?.sourceUrl);
      if (!sourceUrl) {
        throw new MoleculerError('sourceUrl must be a valid http(s) URL', 400, 'INVALID_INPUT');
      }

      if (!this.isAllowedSourceOrigin(sourceUrl)) {
        throw new MoleculerError('sourceUrl must resolve to a trusted local ActivityPods origin', 403, 'FORBIDDEN');
      }

      const resource = await this.getFileResource(ctx, sourceUrl);
      const localPath = this.resolveLocalPath(resource);
      const stat = await fs.promises.stat(localPath);

      if (stat.size <= 0) {
        throw new MoleculerError('Resolved source file is empty', 404, 'NOT_FOUND');
      }
      if (stat.size > this.settings.maxSourceBytes) {
        throw new MoleculerError('Resolved source file exceeds the configured maximum', 422, 'PAYLOAD_TOO_LARGE');
      }

      const sniffBuffer = await this.readSniffBytes(localPath, 512);
      const headerMime = this.normalizeMimeType(
        resource['semapps:mimeType'] || resource.mediaType || resource.mimeType
      );
      const mimeType = this.chooseMediaMimeType(headerMime, this.sniffMediaMimeType(sniffBuffer));
      if (!mimeType) {
        throw new MoleculerError('Resolved source file has an unsupported MIME type', 415, 'UNSUPPORTED_MEDIA_TYPE');
      }

      ctx.meta.$responseType = mimeType;
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Content-Length': String(stat.size),
        'Content-Disposition': 'inline'
      };

      return fs.createReadStream(localPath);
    },

    async ingestAsset(this: InternalMediaPipelineApiServiceThis, ctx: InternalMediaPipelineApiContext) {
      const asset = this.normalizeAssetPayload(ctx.params?.asset);
      if (!asset) {
        throw new MoleculerError('asset payload is required', 400, 'INVALID_INPUT');
      }

      const activityPubBinding = this.normalizeActivityPubBinding(ctx.params?.bindings?.activitypub);
      const mediaPipelineSignals = this.normalizeSignals(ctx.params?.signals);
      const moderation = this.normalizeModerationDecision(ctx.params?.moderation);
      const candidateSourceUrls = this.resolveCandidateSourceUrls(asset);
      const updatedResources: string[] = [];
      const skippedResources: { sourceUrl: string; reason: string }[] = [];

      for (const sourceUrl of candidateSourceUrls) {
        if (!this.isAllowedSourceOrigin(sourceUrl)) {
          skippedResources.push({ sourceUrl, reason: 'untrusted_origin' });
          continue;
        }

        let existing;
        try {
          existing = await this.getFileResource(ctx, sourceUrl);
        } catch (error) {
          if (error && typeof error === 'object' && (error as { code?: unknown }).code === 404) {
            skippedResources.push({ sourceUrl, reason: 'not_found' });
            continue;
          }
          throw error;
        }

        const next = this.mergeMediaAsset(existing, asset, activityPubBinding, mediaPipelineSignals, moderation);
        await ctx.call('ldp.resource.put', {
          resourceUri: sourceUrl,
          resource: next,
          contentType: JSON_LD,
          webId: 'system'
        });
        await this.persistMediaPipelineMetadata(ctx, sourceUrl, asset, mediaPipelineSignals, moderation);

        updatedResources.push(sourceUrl);
      }

      ctx.meta.$statusCode = 202;
      return {
        ok: true,
        assetId: asset.assetId,
        signalCount: mediaPipelineSignals.length,
        moderationAction: moderation?.appliedAction || 'accept',
        updatedCount: updatedResources.length,
        updatedResources,
        skippedCount: skippedResources.length,
        skippedResources
      };
    }
  },

  methods: {
    parseBearerToken(authHeader: unknown) {
      if (!authHeader || typeof authHeader !== 'string') return null;
      const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      return match ? match[1] : null;
    },

    safeTokenEquals(expected: unknown, provided: unknown) {
      if (!expected || !provided) return false;
      const exp = Buffer.from(String(expected), 'utf8');
      const got = Buffer.from(String(provided), 'utf8');
      const maxLen = Math.max(exp.length, got.length);
      const expPadded = Buffer.alloc(maxLen, 0);
      const gotPadded = Buffer.alloc(maxLen, 0);
      exp.copy(expPadded);
      got.copy(gotPadded);
      return exp.length === got.length && crypto.timingSafeEqual(expPadded, gotPadded);
    },

    normalizeHttpUrl(value: unknown) {
      if (!value || typeof value !== 'string') return null;
      try {
        const parsed = new URL(value);
        if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username || parsed.password) {
          return null;
        }
        return parsed.toString();
      } catch {
        return null;
      }
    },

    isAllowedSourceOrigin(this: InternalMediaPipelineApiServiceThis, sourceUrl: string) {
      const parsed = new URL(sourceUrl);
      const allowedOrigins = new Set(this.settings.allowedSourceOrigins);
      if (this.settings.baseUrl) {
        allowedOrigins.add(new URL(this.settings.baseUrl).origin);
      }
      return allowedOrigins.has(parsed.origin);
    },

    async getFileResource(ctx: InternalMediaPipelineApiContext, resourceUri: string) {
      const resource = await ctx.call<JsonLdDocument>('ldp.resource.get', {
        resourceUri,
        accept: JSON_LD,
        webId: 'system'
      });

      const rawTypes: unknown[] = Array.isArray(resource?.type)
        ? resource.type
        : Array.isArray(resource?.['@type'])
          ? resource['@type']
          : resource?.type || resource?.['@type']
            ? [resource.type || resource['@type']]
            : [];

      const normalizedTypes = rawTypes.map(value => (typeof value === 'string' ? value.trim() : '')).filter(Boolean);

      if (!normalizedTypes.some(type => SEMAPPS_FILE_TYPES.has(type))) {
        throw new MoleculerError('Resource is not a SemApps file', 422, 'UNSUPPORTED_MEDIA_TYPE');
      }

      return resource;
    },

    resolveLocalPath(this: InternalMediaPipelineApiServiceThis, resource: JsonLdDocument) {
      const localPath =
        typeof resource?.['semapps:localPath'] === 'string' ? (resource['semapps:localPath'] as string) : null;
      if (!localPath) {
        throw new MoleculerError('Resolved file resource is missing semapps:localPath', 422, 'INVALID_RESOURCE');
      }

      const resolvedPath = path.resolve(localPath);
      const relativeToUploads = path.relative(this.settings.uploadsRoot, resolvedPath);
      if (relativeToUploads === '' || relativeToUploads.startsWith('..') || path.isAbsolute(relativeToUploads)) {
        throw new MoleculerError('Resolved file path is outside the configured uploads root', 403, 'FORBIDDEN');
      }

      return resolvedPath;
    },

    async readSniffBytes(filePath: string, maxBytes: number) {
      const handle = await fs.promises.open(filePath, 'r');
      try {
        const buffer = Buffer.alloc(maxBytes);
        const { bytesRead } = await handle.read(buffer, 0, maxBytes, 0);
        return buffer.subarray(0, bytesRead);
      } finally {
        await handle.close();
      }
    },

    normalizeMimeType(value: unknown) {
      if (typeof value !== 'string' || !value.trim()) return null;
      return value.split(';')[0]!.trim().toLowerCase();
    },

    sniffMediaMimeType(buffer: Buffer) {
      const b = buffer;
      if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
      if (
        b.length >= 8 &&
        b[0] === 0x89 &&
        b[1] === 0x50 &&
        b[2] === 0x4e &&
        b[3] === 0x47 &&
        b[4] === 0x0d &&
        b[5] === 0x0a &&
        b[6] === 0x1a &&
        b[7] === 0x0a
      )
        return 'image/png';
      if (b.length >= 6) {
        const signature = b.subarray(0, 6).toString('ascii');
        if (signature === 'GIF87a' || signature === 'GIF89a') return 'image/gif';
      }
      if (
        b.length >= 12 &&
        b.subarray(0, 4).toString('ascii') === 'RIFF' &&
        b.subarray(8, 12).toString('ascii') === 'WEBP'
      )
        return 'image/webp';
      if (b.length >= 12 && b.subarray(4, 8).toString('ascii') === 'ftyp') {
        const brand = b.subarray(8, 12).toString('ascii');
        if (brand === 'avif' || brand === 'avis') return 'image/avif';
        if (brand === 'M4A ' || brand === 'M4B ') return 'audio/mp4';
        return brand === 'qt  ' ? 'video/quicktime' : 'video/mp4';
      }
      if (b.length >= 4 && b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) return 'video/webm';
      if (b.length >= 12) {
        const start = b.subarray(0, 4).toString('latin1');
        const form = b.subarray(8, 12).toString('latin1');
        if (start === 'OggS') return 'audio/ogg';
        if (start === 'fLaC') return 'audio/flac';
        if (start === 'RIFF' && form === 'WAVE') return 'audio/wav';
        if (start === 'FORM' && (form === 'AIFF' || form === 'AIFC')) return 'audio/aiff';
        if (start.startsWith('ID3')) return 'audio/mpeg';
        // The first frame of a stream without tags: AAC (ADTS), or MPEG audio layer 3.
        if (b[0] === 0xff && (b[1]! & 0xf6) === 0xf0) return 'audio/aac';
        if (b[0] === 0xff && (b[1]! & 0xe6) === 0xe2) return 'audio/mpeg';
      }
      return null;
    },

    chooseMediaMimeType(headerMime: string | null | undefined, sniffedMime: string | null) {
      // MP4 and WebM hold sound alone as well as video, and their first bytes don't say which.
      if (headerMime?.startsWith('audio/') && sniffedMime === headerMime.replace('audio/', 'video/')) return headerMime;
      if (sniffedMime && headerMime && headerMime !== 'application/octet-stream' && sniffedMime !== headerMime) {
        return null;
      }

      const candidate = sniffedMime || headerMime;
      if (!candidate) return null;
      return /^(image|video|audio)\//.test(candidate) ? candidate : null;
    },

    normalizeAssetPayload(
      this: InternalMediaPipelineApiServiceThis,
      asset: Record<string, unknown> | null | undefined
    ) {
      if (!asset || typeof asset !== 'object' || Array.isArray(asset)) return null;
      if (typeof asset.assetId !== 'string' || !asset.assetId.trim()) return null;
      if (typeof asset.ownerId !== 'string' || !asset.ownerId.trim()) return null;
      if (typeof asset.canonicalUrl !== 'string' || !this.normalizeHttpUrl(asset.canonicalUrl)) return null;
      if (typeof asset.mimeType !== 'string' || !asset.mimeType.trim()) return null;
      return asset as MediaAsset;
    },

    normalizeActivityPubBinding(
      this: InternalMediaPipelineApiServiceThis,
      binding: Record<string, unknown> | null | undefined
    ) {
      if (!binding || typeof binding !== 'object' || Array.isArray(binding)) return null;
      const url = this.normalizeHttpUrl(binding.url);
      if (!url || typeof binding.mediaType !== 'string' || !binding.mediaType.trim()) {
        return null;
      }

      return {
        url,
        mediaType: binding.mediaType.trim()
      };
    },

    normalizeSignals(this: InternalMediaPipelineApiServiceThis, signals: unknown) {
      if (!Array.isArray(signals)) {
        return [];
      }

      const normalized: SafetySignal[] = [];

      for (const signal of signals) {
        if (!signal || typeof signal !== 'object' || Array.isArray(signal)) {
          continue;
        }

        const source = typeof signal.source === 'string' ? signal.source.trim().toLowerCase() : '';
        if (!SAFETY_SIGNAL_SOURCES.has(source)) {
          continue;
        }

        const labels = [
          ...new Set(
            (Array.isArray(signal.labels) ? signal.labels : [])
              .map((label: unknown) => this.normalizeSignalLabel(label))
              .filter(Boolean) as string[]
          )
        ].slice(0, MAX_SIGNAL_LABELS);

        const next: SafetySignal = {
          source,
          labels
        };

        if (typeof signal.confidence === 'number' && Number.isFinite(signal.confidence)) {
          next.confidence = Math.max(0, Math.min(1, signal.confidence));
        }

        const raw = this.normalizeSignalRaw(signal.raw);
        if (raw !== undefined) {
          next.raw = raw;
        }

        normalized.push(next);
        if (normalized.length >= MAX_SIGNAL_COUNT) {
          break;
        }
      }

      return normalized;
    },

    normalizeModerationDecision(
      this: InternalMediaPipelineApiServiceThis,
      value: Record<string, unknown> | null | undefined
    ) {
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        return null;
      }

      const desiredAction =
        typeof value.desiredAction === 'string' ? value.desiredAction.trim().toLowerCase() : 'accept';
      const appliedAction =
        typeof value.appliedAction === 'string' ? value.appliedAction.trim().toLowerCase() : 'accept';
      const moduleId = typeof value.moduleId === 'string' ? value.moduleId.trim() : '';
      const traceId = typeof value.traceId === 'string' ? value.traceId.trim() : '';

      if (!moduleId || !traceId) {
        return null;
      }

      const moderation: ModerationDecision = {
        moduleId,
        traceId,
        mode: typeof value.mode === 'string' ? value.mode.trim().toLowerCase() : 'dry-run',
        desiredAction: ['accept', 'label', 'filter', 'reject'].includes(desiredAction) ? desiredAction : 'accept',
        appliedAction: ['accept', 'label', 'filter', 'reject'].includes(appliedAction) ? appliedAction : 'accept',
        matchedLabels: [
          ...new Set(
            (Array.isArray(value.matchedLabels) ? value.matchedLabels : [])
              .map((label: unknown) => this.normalizeSignalLabel(label))
              .filter(Boolean) as string[]
          )
        ],
        matchedSources: [
          ...new Set(
            (Array.isArray(value.matchedSources) ? value.matchedSources : [])
              .map((source: unknown) => (typeof source === 'string' ? source.trim().toLowerCase() : ''))
              .filter(Boolean)
          )
        ],
        markSensitive: value.markSensitive === true
      };

      if (typeof value.confidence === 'number' && Number.isFinite(value.confidence)) {
        moderation.confidence = Math.max(0, Math.min(1, value.confidence));
      }
      if (typeof value.reason === 'string' && value.reason.trim()) {
        moderation.reason = value.reason.trim().slice(0, 240);
      }
      if (typeof value.contentWarning === 'string' && value.contentWarning.trim()) {
        moderation.contentWarning = value.contentWarning.trim().slice(0, 160);
      }

      return moderation;
    },

    normalizeSignalLabel(value: unknown) {
      if (typeof value !== 'string') {
        return undefined;
      }

      const normalized = value
        // eslint-disable-next-line no-control-regex -- Deliberately match individual control or ignorable code points at this input boundary.
        .replace(/[\u0000-\u001F\u007F]/g, '')
        .trim()
        .toLowerCase();

      if (!normalized) {
        return undefined;
      }

      return normalized.slice(0, MAX_SIGNAL_LABEL_LENGTH);
    },

    normalizeSignalRaw(value: unknown) {
      if (value === undefined) {
        return undefined;
      }

      try {
        const serialized = JSON.stringify(value);
        if (typeof serialized !== 'string') {
          return undefined;
        }

        if (Buffer.byteLength(serialized, 'utf8') <= MAX_SIGNAL_RAW_BYTES) {
          return JSON.parse(serialized);
        }
      } catch {
        return undefined;
      }

      return { truncated: true };
    },

    resolveCandidateSourceUrls(this: InternalMediaPipelineApiServiceThis, asset: MediaAsset) {
      const values = Array.isArray(asset.sourceUrls) ? asset.sourceUrls : [];
      return [...new Set(values.map((value: unknown) => this.normalizeHttpUrl(value)).filter(Boolean))] as string[];
    },

    ensureMediaPipelineContext(resource: JsonLdDocument) {
      const existing: unknown[] = Array.isArray(resource['@context'])
        ? [...resource['@context']]
        : resource['@context']
          ? [resource['@context']]
          : [];

      const hasContext = existing.some(value => {
        if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
        return (value as Record<string, unknown>).apods === APODS;
      });

      if (!hasContext) {
        existing.push(MEDIA_PIPELINE_CONTEXT);
      }

      resource['@context'] = existing;
    },

    mergeMediaAsset(
      this: InternalMediaPipelineApiServiceThis,
      existing: JsonLdDocument,
      asset: MediaAsset,
      activityPubBinding: ActivityPubBinding | null,
      mediaPipelineSignals: SafetySignal[],
      moderation: ModerationDecision | null
    ) {
      const next: JsonLdDocument = { ...existing };
      const preferredUrl = activityPubBinding?.url || asset.canonicalUrl;
      const preferredMimeType = activityPubBinding?.mediaType || asset.mimeType;

      this.ensureMediaPipelineContext(next);

      // Public wins: once a public post has promoted this file, a late private
      // result (from the upload-time ingest) must not swap the public CDN URL
      // back for a private one.
      const incomingVisibility = asset.visibility === 'private' ? 'private' : 'public';
      const currentVisibility = existing?.['apods:mediaPipelineVisibility'] || existing?.mediaPipelineVisibility;
      const keepCurrentDelivery = currentVisibility === 'public' && incomingVisibility === 'private';

      if (!keepCurrentDelivery) {
        const fileUri = existing?.id || existing?.['@id'];
        const uploadMimeType = this.normalizeMimeType(existing?.['semapps:mimeType']);
        next.url = preferredUrl;
        // When the pipeline keeps the file on the pod (no private store), the
        // pod serves the upload's own bytes at that URL, whatever the
        // pipeline made of them, so the type stays the upload's.
        next.mediaType = preferredUrl === fileUri && uploadMimeType ? uploadMimeType : preferredMimeType;
        next['apods:mediaPipelineVisibility'] = incomingVisibility;
        // An animated GIF the pipeline published as a short silent MP4: the
        // file now serves video, to be shown like a GIF. Its posts go out as a
        // Video with presentation "gif" (middlewares/media-audience.mts). The
        // poster (`icon`) is the pipeline's too, so it goes with it.
        const wasGifVideo = PRESENTATION_KEYS.some(key => existing?.[key] !== undefined);
        for (const key of PRESENTATION_KEYS) delete next[key];
        if (wasGifVideo) delete next.icon;
        if (preferredUrl !== fileUri && this.isGifVideoAsset(asset, preferredMimeType)) {
          next.presentation = 'gif';
          const poster = this.selectPublicPoster(asset);
          if (poster) next.icon = poster;
        }
        // The pod redirects readers to this URL only while this pod-signed
        // binding matches it: the file's own properties are writable by its
        // owner through LDP (utils/media-delivery-binding.mts).
        for (const key of BINDING_KEYS) delete next[key];
        const binding = signDeliveryBinding(existing?.id || existing?.['@id'], preferredUrl, readBindingSecret());
        if (binding) next[BINDING_PROPERTY] = binding;
      }

      if (!next.name && typeof asset.alt === 'string' && asset.alt.trim()) {
        next.name = asset.alt.trim();
      }
      if (typeof asset.contentWarning === 'string' && asset.contentWarning.trim()) {
        next.summary = asset.contentWarning.trim();
        next['as:summary'] = asset.contentWarning.trim();
      }
      if (asset.isSensitive === true) {
        next.sensitive = true;
        next['as:sensitive'] = true;
      }
      if (typeof asset.width === 'number' && Number.isFinite(asset.width)) {
        next.width = asset.width;
      }
      if (typeof asset.height === 'number' && Number.isFinite(asset.height)) {
        next.height = asset.height;
      }
      if (typeof asset.size === 'number' && Number.isFinite(asset.size)) {
        next.size = asset.size;
      }
      // digestMultibase describes the pipeline's original. Readers are sent to
      // `url`, which for video is the playback rendition (other bytes), so the
      // digest is only kept when `url` is that original.
      if (keepCurrentDelivery) {
        // url stays as it was; so does its digest
      } else if (
        typeof asset.digestMultibase === 'string' &&
        asset.digestMultibase.trim() &&
        preferredUrl === asset.canonicalUrl
      ) {
        next.digestMultibase = asset.digestMultibase.trim();
      } else {
        delete next.digestMultibase;
      }
      if (Array.isArray(asset.focalPoint) && asset.focalPoint.length === 2) {
        next.focalPoint = asset.focalPoint;
      }
      if (typeof asset.blurhash === 'string' && asset.blurhash.trim()) {
        // Mastodon's spelling, a defined term (utils/media-jsonld-terms.mts).
        next.blurhash = asset.blurhash.trim();
        delete next.blurHash;
      }

      const normalizedDuration = this.normalizeDuration(asset.duration);
      if (normalizedDuration) {
        next.duration = normalizedDuration;
      }

      if (Array.isArray(mediaPipelineSignals) && mediaPipelineSignals.length > 0) {
        next.mediaPipelineSignals = mediaPipelineSignals;
        next.mediaPipelineSignalLabels = [
          ...new Set(mediaPipelineSignals.flatMap(signal => (Array.isArray(signal.labels) ? signal.labels : [])))
        ];
        next.mediaPipelineSignalSources = [
          ...new Set(
            mediaPipelineSignals.map(signal => (typeof signal.source === 'string' ? signal.source : '')).filter(Boolean)
          )
        ];
        next.mediaPipelineSignalsUpdatedAt = new Date().toISOString();
        next['apods:mediaPipelineSignalsJson'] = JSON.stringify(mediaPipelineSignals);
        next['apods:mediaPipelineSignalLabel'] = next.mediaPipelineSignalLabels;
        next['apods:mediaPipelineSignalSource'] = next.mediaPipelineSignalSources;
        next['apods:mediaPipelineSignalsUpdatedAt'] = next.mediaPipelineSignalsUpdatedAt;
      }

      if (moderation && moderation.appliedAction && moderation.appliedAction !== 'accept') {
        const moderationUpdatedAt = new Date().toISOString();
        next.mediaPipelineModeration = {
          moduleId: moderation.moduleId,
          traceId: moderation.traceId,
          mode: moderation.mode,
          desiredAction: moderation.desiredAction,
          appliedAction: moderation.appliedAction,
          matchedLabels: moderation.matchedLabels,
          matchedSources: moderation.matchedSources,
          confidence: moderation.confidence,
          reason: moderation.reason,
          updatedAt: moderationUpdatedAt
        };
        next.mediaPipelineModerationAction = moderation.appliedAction;
        next.mediaPipelineModerationLabels = moderation.matchedLabels;
        next['apods:mediaPipelineModerationModuleId'] = moderation.moduleId;
        next['apods:mediaPipelineModerationTraceId'] = moderation.traceId;
        next['apods:mediaPipelineModerationMode'] = moderation.mode;
        next['apods:mediaPipelineModerationDesiredAction'] = moderation.desiredAction;
        next['apods:mediaPipelineModerationAction'] = moderation.appliedAction;
        next['apods:mediaPipelineModerationLabel'] = moderation.matchedLabels;
        next['apods:mediaPipelineModerationSource'] = moderation.matchedSources;
        next['apods:mediaPipelineModerationUpdatedAt'] = moderationUpdatedAt;
        if (typeof moderation.confidence === 'number' && Number.isFinite(moderation.confidence)) {
          next['apods:mediaPipelineModerationConfidence'] = moderation.confidence;
        }
        if (typeof moderation.reason === 'string' && moderation.reason) {
          next['apods:mediaPipelineModerationReason'] = moderation.reason;
        }
        if (moderation.markSensitive === true) {
          next.sensitive = true;
          next['as:sensitive'] = true;
        }
        if (!next.summary && typeof moderation.contentWarning === 'string' && moderation.contentWarning) {
          next.summary = moderation.contentWarning;
          next['as:summary'] = moderation.contentWarning;
        }
        if (typeof moderation.contentWarning === 'string' && moderation.contentWarning) {
          next['apods:mediaPipelineModerationContentWarning'] = moderation.contentWarning;
        }
      }

      return next;
    },

    /** An asset that says it is a GIF shown as video, and is delivered as an MP4. */
    isGifVideoAsset(this: InternalMediaPipelineApiServiceThis, asset: MediaAsset, deliveredMimeType: unknown) {
      return (
        asset?.presentation === 'gif' &&
        this.normalizeMimeType(asset.mimeType) === 'video/mp4' &&
        this.normalizeMimeType(deliveredMimeType) === 'video/mp4'
      );
    },

    /**
     * The asset's poster frame, as an AS Image for the attachment's `icon`
     * (Mastodon shows it before the video loads). Only a public-tier URL: a
     * private-tier one opens only with a short-lived signature, so it would
     * not load for anyone a post is delivered to.
     */
    selectPublicPoster(this: InternalMediaPipelineApiServiceThis, asset: MediaAsset) {
      if (asset?.visibility === 'private') return null;
      const variants = (asset?.variants && typeof asset.variants === 'object' ? asset.variants : {}) as Record<
        string,
        unknown
      >;
      for (const candidate of [variants.preview, variants.thumbnail]) {
        const url = typeof candidate === 'string' ? this.normalizeHttpUrl(candidate) : null;
        if (!url || !url.startsWith('https:') || isPrivateMediaUrl(url)) continue;
        const mediaType = inferMimeFromUrl(url);
        const poster: { type: string; url: string; mediaType?: string } = { type: 'Image', url };
        if (mediaType && mediaType.startsWith('image/')) poster.mediaType = mediaType;
        return poster;
      }
      return null;
    },

    async persistMediaPipelineMetadata(
      this: InternalMediaPipelineApiServiceThis,
      ctx: InternalMediaPipelineApiContext,
      resourceUri: string,
      asset: MediaAsset,
      mediaPipelineSignals: SafetySignal[],
      moderation: ModerationDecision | null
    ) {
      const metadata = this.buildMediaPipelineMetadata(resourceUri, asset, mediaPipelineSignals, moderation);
      const quads = await ctx.call<RdfQuad[]>('jsonld.parser.toQuads', { input: metadata });
      const insertQuads = quads.filter(
        quad =>
          quad.subject.termType === 'NamedNode' &&
          quad.subject.value === resourceUri &&
          MEDIA_PIPELINE_PREDICATES.includes(quad.predicate.value)
      );
      const deleteTriples = MEDIA_PIPELINE_PREDICATES.map(
        (predicate, index) => `OPTIONAL { <${resourceUri}> <${predicate}> ?existing${index} . }`
      ).join('\n');
      const deleteTemplate = MEDIA_PIPELINE_PREDICATES.map(
        (predicate, index) => `<${resourceUri}> <${predicate}> ?existing${index} .`
      ).join('\n');
      let query = `DELETE {\n${deleteTemplate}\n}`;
      if (insertQuads.length > 0) {
        query += `\nINSERT {\n${insertQuads.map(quad => this.quadToSparql(quad)).join('\n')}\n}`;
      }
      query += `\nWHERE {\n${deleteTriples}\n}`;

      await ctx.call('triplestore.update', {
        query,
        dataset: getDatasetFromUri(resourceUri),
        webId: 'system'
      });
    },

    buildMediaPipelineMetadata(
      resourceUri: string,
      asset: MediaAsset,
      mediaPipelineSignals: SafetySignal[],
      moderation: ModerationDecision | null
    ) {
      const metadata: JsonLdDocument = {
        '@context': ['https://www.w3.org/ns/activitystreams', MEDIA_PIPELINE_CONTEXT],
        id: resourceUri
      };

      if (typeof asset.contentWarning === 'string' && asset.contentWarning.trim()) {
        metadata['as:summary'] = asset.contentWarning.trim();
      }
      if (asset.isSensitive === true) {
        metadata['as:sensitive'] = true;
      }
      if (Array.isArray(mediaPipelineSignals) && mediaPipelineSignals.length > 0) {
        const signalLabels = [
          ...new Set(mediaPipelineSignals.flatMap(signal => (Array.isArray(signal.labels) ? signal.labels : [])))
        ];
        const signalSources = [
          ...new Set(
            mediaPipelineSignals.map(signal => (typeof signal.source === 'string' ? signal.source : '')).filter(Boolean)
          )
        ];
        metadata['apods:mediaPipelineSignalsJson'] = JSON.stringify(mediaPipelineSignals);
        metadata['apods:mediaPipelineSignalLabel'] = signalLabels;
        metadata['apods:mediaPipelineSignalSource'] = signalSources;
        metadata['apods:mediaPipelineSignalsUpdatedAt'] = new Date().toISOString();
      }
      if (moderation && moderation.appliedAction && moderation.appliedAction !== 'accept') {
        const moderationUpdatedAt = new Date().toISOString();
        metadata['apods:mediaPipelineModerationModuleId'] = moderation.moduleId;
        metadata['apods:mediaPipelineModerationTraceId'] = moderation.traceId;
        metadata['apods:mediaPipelineModerationMode'] = moderation.mode;
        metadata['apods:mediaPipelineModerationDesiredAction'] = moderation.desiredAction;
        metadata['apods:mediaPipelineModerationAction'] = moderation.appliedAction;
        metadata['apods:mediaPipelineModerationLabel'] = moderation.matchedLabels;
        metadata['apods:mediaPipelineModerationSource'] = moderation.matchedSources;
        metadata['apods:mediaPipelineModerationUpdatedAt'] = moderationUpdatedAt;
        if (typeof moderation.confidence === 'number' && Number.isFinite(moderation.confidence)) {
          metadata['apods:mediaPipelineModerationConfidence'] = moderation.confidence;
        }
        if (typeof moderation.reason === 'string' && moderation.reason) {
          metadata['apods:mediaPipelineModerationReason'] = moderation.reason;
        }
        if (moderation.markSensitive === true) {
          metadata['as:sensitive'] = true;
        }
        if (typeof moderation.contentWarning === 'string' && moderation.contentWarning) {
          metadata['apods:mediaPipelineModerationContentWarning'] = moderation.contentWarning;
          if (!metadata['as:summary']) {
            metadata['as:summary'] = moderation.contentWarning;
          }
        }
      }

      return metadata;
    },

    quadToSparql(this: InternalMediaPipelineApiServiceThis, quad: RdfQuad) {
      return `<${quad.subject.value}> <${quad.predicate.value}> ${this.rdfTermToSparql(quad.object)} .`;
    },

    rdfTermToSparql(term: RdfTerm) {
      if (term.termType === 'NamedNode') {
        return `<${term.value}>`;
      }
      if (term.termType === 'Literal') {
        if (term.datatype?.value === 'http://www.w3.org/2001/XMLSchema#string') {
          return `'''${term.value?.replace(/'/g, "\\'")}'''`;
        }
        if (term.datatype?.value === 'http://www.w3.org/1999/02/22-rdf-syntax-ns#langString') {
          return `'''${term.value}'''@${term.language}`;
        }
        return `"${term.value}"^^<${term.datatype.value}>`;
      }
      throw new Error(`Unsupported RDF term type: ${term.termType}`);
    },

    normalizeDuration(value: unknown) {
      if (typeof value === 'string' && value.trim()) {
        return value.trim();
      }

      if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
        return undefined;
      }

      const normalizedSeconds = Number(value.toFixed(3));
      return `PT${normalizedSeconds}S`;
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalMediaPipelineApiService;
