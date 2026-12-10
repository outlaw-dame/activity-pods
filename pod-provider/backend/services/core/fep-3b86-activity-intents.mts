/**
 * FEP-3B86 — Activity Intents
 * https://w3id.org/fep/3b86
 *
 * Publishes Activity Intent link templates in the WebFinger response and
 * exposes the matching home-server intent endpoints. Public intent endpoints
 * are GET-only and never mutate state; they redirect to a frontend confirmation
 * workflow. The frontend performs any Activity only after explicit confirmation.
 *
 * Follow confirmation uses the existing read-only `followable.resolveTarget`
 * authority through a separate authenticated route. This preserves the original
 * followed object while delivering the Follow to the actor that owns a
 * followable non-actor resource (for example a Note's attributedTo actor).
 *
 * IMPORTANT: only advertise workflows this provider can execute with correct
 * ActivityPub delivery semantics. Like/Flag/Block and threaded Create support
 * require additional object-owner/moderation resolution and are deliberately
 * not advertised until those execution paths exist.
 */

import { createRequire } from 'node:module';

/** An Activity Intent the provider advertises. */
interface IntentDefinition {
  type: string;
  frontendPath: string;
  params: string[];
  hasWorkflow?: boolean;
}
/** An intent's query parameters, as the endpoints read them. */
type IntentParams = Record<string, string>;
/** The answer of followable.resolveTarget, as far as the action reads it. */
interface ResolvedTarget {
  success?: boolean;
  recipientUri?: unknown;
}
/** The parts of a Moleculer Context the actions and the methods use. */
interface Fep3b86Context {
  params: Record<string, unknown> & { baseUrl?: string; object?: string };
  meta?: { webId?: string; $statusCode?: number; $responseHeaders?: Record<string, string> };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the lifecycle handler, the actions and the methods use. */
interface Fep3b86ServiceThis {
  settings: { baseUrl: string; frontendUrl: string; intents: IntentDefinition[] };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  buildLinks: (baseUrl: string) => { rel: string; template: string }[];
  runIntent: (ctx: Fep3b86Context, type: string) => { error?: string; redirect?: string };
  sanitizeParams: (raw: Record<string, unknown>, intent: IntentDefinition) => IntentParams;
  validateParams: (params: IntentParams, intent: IntentDefinition) => { ok: boolean; error?: string };
  buildFrontendUrl: (intent: IntentDefinition, params: IntentParams) => string;
}

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string; FRONTEND_URL?: string };

const REL_NS = 'https://w3id.org/fep/3b86/';

const INTENT_DEFINITIONS: IntentDefinition[] = [
  { type: 'Follow', frontendPath: '/i/follow', params: ['object'] },
  { type: 'Announce', frontendPath: '/i/announce', params: ['object'] },
  {
    type: 'Create',
    frontendPath: '/i/create',
    params: ['type', 'name', 'summary', 'content', 'attachment', 'tag', 'startTime', 'endTime', 'describes']
  },
  { type: 'Object', frontendPath: '/i/object', params: ['object'], hasWorkflow: false }
];

const WORKFLOW_PARAMS = ['on-success', 'on-cancel'];
const CLOSE_TOKEN = '(close)';
const MAX_PARAM_LENGTH = 4096;
const SAFE_PARAM_KEYS = new Set([
  ...INTENT_DEFINITIONS.flatMap(d => d.params),
  ...WORKFLOW_PARAMS
]);

export const Fep3b86ActivityIntentsService = {
  name: 'fep-3b86-activity-intents',
  dependencies: ['api', 'followable'],

  settings: {
    baseUrl: CONFIG.BASE_URL,
    frontendUrl: CONFIG.FRONTEND_URL || CONFIG.BASE_URL,
    intents: INTENT_DEFINITIONS
  },

  async started(this: Fep3b86ServiceThis) {
    if (!this.settings.baseUrl) {
      throw new Error('fep-3b86-activity-intents: baseUrl is required');
    }

    const aliases: Record<string, string> = {};
    for (const intent of this.settings.intents) {
      aliases[`GET /${intent.type.toLowerCase()}`] =
        `fep-3b86-activity-intents.handle${intent.type}`;
    }

    // Public FEP entry points. These only validate and redirect to confirmation.
    await this.broker.call('api.addRoute', {
      route: {
        path: '/intents',
        name: 'fep-3b86-activity-intents',
        bodyParsers: false,
        aliases
      }
    });

    // Read-only resolution used only after the signed-in user confirms Follow.
    // Keep this separate from the public FEP route so arbitrary intent links do
    // not create an unauthenticated remote-dereference surface.
    await this.broker.call('api.addRoute', {
      route: {
        path: '/api/intents',
        name: 'fep-3b86-activity-intents-resolution',
        authentication: true,
        authorization: true,
        bodyParsers: false,
        aliases: {
          'GET /follow/resolve': 'fep-3b86-activity-intents.resolveFollowTarget'
        }
      }
    });
  },

  actions: {
    getLinks: {
      params: {
        baseUrl: { type: 'string', optional: true }
      },
      handler(this: Fep3b86ServiceThis, ctx: Fep3b86Context) {
        return this.buildLinks(ctx.params.baseUrl || this.settings.baseUrl);
      }
    },

    handleFollow: {
      handler(this: Fep3b86ServiceThis, ctx: Fep3b86Context) {
        return this.runIntent(ctx, 'Follow');
      }
    },
    handleAnnounce: {
      handler(this: Fep3b86ServiceThis, ctx: Fep3b86Context) {
        return this.runIntent(ctx, 'Announce');
      }
    },
    handleCreate: {
      handler(this: Fep3b86ServiceThis, ctx: Fep3b86Context) {
        return this.runIntent(ctx, 'Create');
      }
    },
    handleObject: {
      handler(this: Fep3b86ServiceThis, ctx: Fep3b86Context) {
        return this.runIntent(ctx, 'Object');
      }
    },

    resolveFollowTarget: {
      params: {
        object: { type: 'string', min: 1, max: MAX_PARAM_LENGTH }
      },
      async handler(ctx: Fep3b86Context) {
        if (!isAbsoluteHttpUrl(ctx.params.object)) {
          if (ctx.meta) ctx.meta.$statusCode = 400;
          return { error: 'Invalid URL for parameter "object"' };
        }

        const resolved = (await ctx.call('followable.resolveTarget', {
          objectUri: ctx.params.object,
          webId: ctx.meta?.webId,
          requireFollowersCollection: false
        })) as ResolvedTarget | null | undefined;

        if (!resolved || resolved.success !== true || !isAbsoluteHttpUrl(resolved.recipientUri)) {
          if (ctx.meta) ctx.meta.$statusCode = 422;
          return { error: 'Follow target could not be resolved to a deliverable actor' };
        }

        return {
          object: ctx.params.object,
          recipient: resolved.recipientUri
        };
      }
    }
  },

  methods: {
    buildLinks(this: Fep3b86ServiceThis, baseUrl: string) {
      const root = stripTrailingSlash(baseUrl);
      return this.settings.intents.map(intent => {
        const path = `/intents/${intent.type.toLowerCase()}`;
        const placeholders = [...intent.params];
        if (intent.hasWorkflow !== false) placeholders.push(...WORKFLOW_PARAMS);
        const query = placeholders.map(p => `${p}={${p}}`).join('&');
        return {
          rel: `${REL_NS}${intent.type}`,
          template: `${root}${path}?${query}`
        };
      });
    },

    runIntent(this: Fep3b86ServiceThis, ctx: Fep3b86Context, type: string) {
      const intent = this.settings.intents.find(d => d.type === type);
      if (!intent) {
        throw new Error(`fep-3b86-activity-intents: unknown intent type ${type}`);
      }

      const sanitized = this.sanitizeParams(ctx.params || {}, intent);
      const validation = this.validateParams(sanitized, intent);
      if (!validation.ok) {
        if (ctx.meta) ctx.meta.$statusCode = 400;
        return { error: validation.error };
      }

      const target = this.buildFrontendUrl(intent, sanitized);
      if (ctx.meta) {
        ctx.meta.$statusCode = 302;
        ctx.meta.$responseHeaders = { Location: target };
      }
      return { redirect: target };
    },

    sanitizeParams(raw: Record<string, unknown>, intent: IntentDefinition) {
      const out: IntentParams = {};
      const allowed = new Set([
        ...intent.params,
        ...(intent.hasWorkflow !== false ? WORKFLOW_PARAMS : [])
      ]);
      for (const [key, value] of Object.entries(raw)) {
        if (typeof value !== 'string') continue;
        // RFC 6570 callers replace unsupported/undefined values with empty
        // strings. Treat those optional values as absent rather than invalid.
        if (value.length === 0) continue;
        if (value.length > MAX_PARAM_LENGTH) continue;
        if (!SAFE_PARAM_KEYS.has(key)) continue;
        if (!allowed.has(key)) continue;
        out[key] = value;
      }
      return out;
    },

    validateParams(params: IntentParams, intent: IntentDefinition) {
      const urlParams = ['object', 'attachment', 'tag', 'describes'];
      for (const key of urlParams) {
        if (params[key] !== undefined && !isAbsoluteHttpUrl(params[key])) {
          return { ok: false, error: `Invalid URL for parameter "${key}"` };
        }
      }

      const requiresObject = intent.params.includes('object') && intent.type !== 'Create';
      if (requiresObject && !params.object) {
        return { ok: false, error: 'Missing required parameter "object"' };
      }

      for (const key of WORKFLOW_PARAMS) {
        if (params[key] === undefined) continue;
        if (params[key] === CLOSE_TOKEN) continue;
        if (!isAbsoluteHttpUrl(params[key])) {
          return { ok: false, error: `Invalid value for "${key}" (must be (close) or an absolute URL)` };
        }
      }

      return { ok: true };
    },

    buildFrontendUrl(this: Fep3b86ServiceThis, intent: IntentDefinition, params: IntentParams) {
      const root = stripTrailingSlash(this.settings.frontendUrl);
      const search = new URLSearchParams();
      for (const [key, value] of Object.entries(params)) {
        search.append(key, value);
      }
      const qs = search.toString();
      return qs ? `${root}${intent.frontendPath}?${qs}` : `${root}${intent.frontendPath}`;
    }
  },

  // Exposed on the schema, as they always have been.
  INTENT_DEFINITIONS,
  REL_NS,
  MAX_PARAM_LENGTH
};

function stripTrailingSlash(url: unknown) {
  if (typeof url !== 'string') return '';
  return url.endsWith('/') ? url.slice(0, -1) : url;
}

function isAbsoluteHttpUrl(value: unknown) {
  if (typeof value !== 'string' || value.length === 0) return false;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if (parsed.username !== '' || parsed.password !== '') return false;
    return true;
  } catch {
    return false;
  }
}

// Moleculer's service loader reads the default export.
export default Fep3b86ActivityIntentsService;
