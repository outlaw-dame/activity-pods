import crypto from 'crypto';
import moleculerWeb from 'moleculer-web';
import moleculer from 'moleculer';

/**
 * moleculer-web's errors, as the route hook uses them. Its declarations give UnAuthorizedError two parameters;
 * the hook passes a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}
/** Why a topic was refused. */
interface TopicDenial {
  topic: string;
  reasonCode: string;
  message: string;
}
/** The decision on one topic. */
interface TopicDecision {
  allowed: boolean;
  denied?: TopicDenial;
}
/** The parts of a Moleculer Context the action and the method use. */
interface TopicAuthorizationContext {
  params?: { principal?: unknown; topics?: unknown };
  meta: { $responseHeaders?: Record<string, string> };
}
/** The parts of the HTTP request the route hook reads. */
interface TopicAuthorizationRequest {
  headers: { authorization?: string; Authorization?: string };
}
/** The parts of the service the lifecycle handler and the action use. */
interface TopicAuthorizationServiceThis {
  settings: { auth: { bearerToken: string }; routePath: string };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: { info: (message: string) => void; warn: (message: string) => void };
  applyResponseHeaders: (ctx: TopicAuthorizationContext) => void;
}

const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };
const { MoleculerError } = moleculer.Errors;

const PHASE1_TOPIC_NOTIFICATIONS = 'notifications';
const PHASE1_TOPIC_PERSONAL_FEED = 'feeds/personal';
const PHASE1_TOPIC_LOCAL_FEED = 'feeds/local';
const PHASE1_TOPIC_GLOBAL_FEED = 'feeds/global';

const PHASE1_TOPICS = new Set([
  'feeds/public/local',
  'feeds/public/remote',
  'feeds/public/unified',
  'feeds/public/canonical',
  PHASE1_TOPIC_NOTIFICATIONS,
  PHASE1_TOPIC_PERSONAL_FEED,
  PHASE1_TOPIC_LOCAL_FEED,
  PHASE1_TOPIC_GLOBAL_FEED
]);

function parseBearerToken(value: unknown) {
  if (!value || typeof value !== 'string') return null;
  const match = /^Bearer\s+(\S+)$/i.exec(value.trim());
  return match ? match[1] : null;
}

function safeTokenEquals(expected: unknown, provided: unknown) {
  if (!expected || !provided) return false;
  const left = Buffer.from(String(expected), 'utf8');
  const right = Buffer.from(String(provided), 'utf8');
  const max = Math.max(left.length, right.length);
  const leftPadded = Buffer.alloc(max, 0);
  const rightPadded = Buffer.alloc(max, 0);
  left.copy(leftPadded);
  right.copy(rightPadded);
  return left.length === right.length && crypto.timingSafeEqual(leftPadded, rightPadded);
}

function normalizePrincipal(value: unknown) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 4096) return null;

  try {
    const parsed = new URL(trimmed);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function normalizeTopics(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return Array.from(
    new Set(
      value
        .filter(item => typeof item === 'string')
        .map(item => item.trim())
        .filter(Boolean)
        .slice(0, 32)
    )
  ).sort();
}

function authorizeTopic(topic: string): TopicDecision {
  if (PHASE1_TOPICS.has(topic)) {
    return { allowed: true };
  }

  if (isExactUriTopic(topic)) {
    return { allowed: true };
  }

  if (isBoundedWildcardTopic(topic)) {
    const segments = splitTopicSegments(topic);
    const wildcardIndex = firstWildcardIndex(segments as string[]);

    if (!looksLikeAuthoritySegment((segments as string[])[0])) {
      return deny(
        topic,
        'wildcard_namespace_forbidden',
        'Wildcard subscriptions are limited to URI-derived ActivityPub topics'
      );
    }

    if (wildcardIndex < 2) {
      return deny(
        topic,
        'wildcard_scope_too_broad',
        'Wildcard subscriptions must include at least one exact path segment after the authority'
      );
    }

    return { allowed: true };
  }

  return deny(topic, 'unsupported_topic', 'The requested topic is not part of the supported streaming surface');
}

function deny(topic: string, reasonCode: string, message: string) {
  return {
    allowed: false,
    denied: {
      topic,
      reasonCode,
      message
    }
  };
}

function isExactUriTopic(topic: unknown) {
  if (typeof topic !== 'string' || !topic || PHASE1_TOPICS.has(topic) || hasWildcardSegments(topic)) {
    return false;
  }

  const segments = splitTopicSegments(topic);
  if (!segments || segments.length === 0) {
    return false;
  }

  const [authority, ...rest] = segments;
  return looksLikeAuthoritySegment(authority) && rest.every(isValidExactTopicSegment);
}

function isBoundedWildcardTopic(topic: unknown) {
  if (typeof topic !== 'string' || !topic || !hasWildcardSegments(topic)) {
    return false;
  }

  const segments = splitTopicSegments(topic);
  if (!segments || segments.length === 0 || segments[0] === '+' || segments[0] === '#') {
    return false;
  }

  let wildcardCount = 0;
  for (let index = 0; index < segments.length; index += 1) {
    const segment = segments[index];
    if (segment === '#') {
      wildcardCount += 1;
      if (index !== segments.length - 1) {
        return false;
      }
      continue;
    }
    if (segment === '+') {
      wildcardCount += 1;
      continue;
    }
    if (!isValidExactTopicSegment(segment)) {
      return false;
    }
  }

  return wildcardCount > 0 && wildcardCount <= 4;
}

function splitTopicSegments(topic: unknown) {
  if (typeof topic !== 'string') return null;
  const trimmed = topic.trim();
  if (!trimmed || trimmed.length > 4096) return null;
  const segments = trimmed.split('/');
  if (segments.length === 0 || segments.length > 64) return null;
  if (segments.some(segment => !segment)) return null;
  return segments;
}

function firstWildcardIndex(segments: string[]) {
  return segments.findIndex(segment => segment === '+' || segment === '#');
}

function hasWildcardSegments(topic: unknown) {
  const segments = splitTopicSegments(topic);
  return !!segments && segments.some(segment => segment === '+' || segment === '#');
}

function looksLikeAuthoritySegment(segment: string | undefined) {
  if (!segment || segment.length > 255 || /[+#]/.test(segment) || containsControlOrWhitespace(segment)) {
    return false;
  }

  return /^(localhost|(\d{1,3}\.){3}\d{1,3}|[a-z0-9.-]+)(:\d{1,5})?$/i.test(segment);
}

function isValidExactTopicSegment(segment: string | undefined) {
  if (!segment || segment.length > 255 || segment === '+' || segment === '#') {
    return false;
  }
  if (/[+#]/.test(segment)) {
    return false;
  }
  return !containsControlOrWhitespace(segment);
}

function containsControlOrWhitespace(value: string) {
  // eslint-disable-next-line no-control-regex -- Deliberately match individual control or ignorable code points at this input boundary.
  return /[\u0000-\u001f\u007f\s]/u.test(value);
}

export const StreamingTopicAuthorizationService = {
  name: 'streaming-topic-authorization',

  dependencies: ['api'],

  settings: {
    auth: {
      bearerToken: process.env.ACTIVITYPODS_TOKEN || process.env.INTERNAL_API_TOKEN || process.env.SIDECAR_TOKEN || ''
    },
    routePath: '/api/internal/streaming'
  },

  async started(this: TopicAuthorizationServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;

    if (!bearerToken) {
      this.logger.warn(
        '[StreamingTopicAuthorization] No internal bearer token configured; all requests will be rejected'
      );
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'streaming-topic-authorization-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false, limit: '64kb' } },
        onBeforeCall: (_ctx: unknown, _route: unknown, req: TopicAuthorizationRequest) => {
          const token = parseBearerToken(req.headers.authorization || req.headers.Authorization);
          if (!safeTokenEquals(bearerToken, token)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
        },
        aliases: {
          'POST /authorize-topics': 'streaming-topic-authorization.authorizeTopics'
        }
      },
      toBottom: false
    });

    this.logger.info(
      '[StreamingTopicAuthorization] Internal route registered under /api/internal/streaming/authorize-topics'
    );
  },

  actions: {
    async authorizeTopics(this: TopicAuthorizationServiceThis, ctx: TopicAuthorizationContext) {
      this.applyResponseHeaders(ctx);

      const principal = normalizePrincipal(ctx.params?.principal);
      if (!principal || principal === 'anon') {
        throw new MoleculerError('principal must be a valid authenticated actor URI', 401, 'LOGIN_REQUIRED');
      }

      const requestedTopics = normalizeTopics(ctx.params?.topics);
      if (requestedTopics.length === 0) {
        throw new MoleculerError('topics must contain at least one supported streaming topic', 400, 'INVALID_TOPICS');
      }

      const allowedTopics: string[] = [];
      const deniedTopics: (TopicDenial | undefined)[] = [];

      for (const topic of requestedTopics) {
        const decision = authorizeTopic(topic);
        if (decision.allowed) {
          allowedTopics.push(topic);
          continue;
        }
        deniedTopics.push(decision.denied);
      }

      return {
        allowedTopics,
        deniedTopics
      };
    }
  },

  methods: {
    applyResponseHeaders(ctx: TopicAuthorizationContext) {
      ctx.meta.$responseHeaders = {
        ...(ctx.meta.$responseHeaders || {}),
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
        'X-Content-Type-Options': 'nosniff'
      };
    }
  }
};

// Moleculer's service loader reads the default export.
export default StreamingTopicAuthorizationService;
