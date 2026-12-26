import { createRequire } from 'node:module';
import { SidecarRemoteFetch, readRemoteFetchSettings } from '../utils/sidecar-remote-fetch.mts';
import type { RemoteFetchSettings } from '../utils/sidecar-remote-fetch.mts';

// moleculer is read only when a sidecar read fails, as before.
const require = createRequire(import.meta.url);

type JsonRecord = Record<string, unknown>;
interface Logger {
  warn: (message: string) => void;
  error: (message: string) => void;
}
/** A remote read as the sidecar client takes it. */
interface RouterFetchRequest {
  url: unknown;
  signAs: unknown;
  accept?: unknown;
  jsonLdContext?: unknown;
}
/** What the sidecar client answers, in the parts the middleware reads. */
interface RouterFetchResult {
  ok?: unknown;
  status?: unknown;
  statusText?: string;
  unavailable?: unknown;
  body?: unknown;
  isText?: unknown;
  [key: string]: unknown;
}
interface RouterClient {
  fetch: (request: RouterFetchRequest) => Promise<RouterFetchResult>;
}
/** The parts of a Moleculer Context the middleware reads. */
interface RouterContext {
  params?: JsonRecord | null;
  meta?: { webId?: unknown } | null;
  service?: { logger?: Logger } | null;
}
type ActionHandler = (ctx: RouterContext) => Promise<unknown>;
export interface RemoteFetchRouterOptions {
  baseUrl?: string;
  settings?: RemoteFetchSettings;
  client?: RouterClient;
  logger?: Logger;
}

/**
 * Sends the pod's remote reads through the sidecar (Tier 2), per
 * POD_REMOTE_FETCH:
 *
 *   direct   today's behaviour: the pod fetches remote servers itself
 *   shadow   the pod still fetches itself and serves that result; the same
 *            read also goes through the sidecar and differences are logged
 *   sidecar  remote reads go through the sidecar only; if it cannot be
 *            reached, the read fails (no direct fallback)
 *
 * Covered: `signature.proxy.query` (signed reads: the /proxy endpoint apps
 * use, ldp.remote.get for pod users, Solid notification channels) and the
 * unsigned branch of `ldp.remote.getNetwork` (system and anonymous reads).
 * JSON and RDF text (Turtle and the like) are carried, with SemApps'
 * JsonLdContext header. Writes (POST, PUT, DELETE through /proxy) and reads
 * of this provider's own URLs are left as they are; writes move to the
 * sidecar in a later phase.
 */

const READ = 'GET';
// SemApps' MIME_TYPES.JSON: getNetwork parses the answer only for this type.
const JSON_LD = 'application/ld+json';

const originOf = (value: unknown) => {
  try {
    return new URL(value as string).origin;
  } catch {
    return null;
  }
};

const headerOf = (headers: unknown, name: string): string | undefined => {
  if (!headers || typeof headers !== 'object') return undefined;
  if (typeof (headers as { get?: unknown }).get === 'function') {
    return (headers as { get: (key: string) => string | null }).get(name) || undefined;
  }
  const key = Object.keys(headers).find(candidate => candidate.toLowerCase() === name);
  const value = key === undefined ? undefined : (headers as JsonRecord)[key];
  return typeof value === 'string' && value ? value : undefined;
};

// A direct read that threw, in the shape the comparison uses.
const failureOf = (error: { code?: unknown } | null | undefined) => ({
  ok: false,
  status: Number.isInteger(error?.code) ? (error as { code: unknown }).code : 502
});

const summarize = (result: unknown): { ok: boolean; status?: unknown } =>
  result && typeof result === 'object'
    ? { ok: Boolean((result as RouterFetchResult).ok), status: (result as RouterFetchResult).status }
    : { ok: false };

export const RemoteFetchRouterMiddleware = ({
  baseUrl,
  settings: settingsOverride,
  client: clientOverride,
  logger
}: RemoteFetchRouterOptions = {}) => {
  const settings = settingsOverride || readRemoteFetchSettings();
  const baseOrigin = originOf(baseUrl || '');
  const configured = Boolean(clientOverride) || (Boolean(settings.endpoint) && Boolean(settings.token));
  const startupLog = logger || console;
  if (settings.mode !== 'direct' && !configured) {
    // `sidecar` must never quietly become direct: its reads are refused until
    // SIDECAR_TOKEN and the endpoint are set. `shadow` serves direct reads anyway.
    startupLog.error(
      `[RemoteFetch] POD_REMOTE_FETCH=${settings.mode} needs SIDECAR_TOKEN and a sidecar endpoint; ` +
        (settings.mode === 'sidecar' ? 'remote reads will be refused' : 'shadow comparison is off')
    );
  }
  const enabled = settings.mode === 'sidecar' || (settings.mode === 'shadow' && configured);
  const client: RouterClient =
    clientOverride ||
    (configured
      ? (new SidecarRemoteFetch({
          endpoint: settings.endpoint,
          token: settings.token,
          timeoutMs: settings.timeoutMs
        }) as unknown as RouterClient)
      : {
          fetch: async () => ({ ok: false, status: 502, statusText: 'remote-fetch-misconfigured', unavailable: true })
        });

  const isRemote = (url: unknown) => {
    const origin = originOf(url);
    return Boolean(origin) && origin !== baseOrigin && /^https?:/.test(origin as string);
  };
  const localSigner = (actorUri: unknown) => (actorUri && originOf(actorUri) === baseOrigin ? actorUri : null);

  const shadowCompare = (log: Logger, url: unknown, direct: unknown, viaSidecar: Promise<RouterFetchResult>) => {
    viaSidecar
      .then(sidecar => {
        const a = summarize(direct);
        const b = summarize(sidecar);
        if (a.ok !== b.ok || a.status !== b.status) {
          log.warn(
            `[RemoteFetch] shadow difference for ${url}: direct ${a.status} / sidecar ${b.status} (${sidecar.statusText || ''})`
          );
        }
      })
      .catch(() => undefined);
  };

  return {
    name: 'RemoteFetchRouterMiddleware',
    localAction(next: ActionHandler, action: { name: string }) {
      if (!enabled) return next;

      if (action.name === 'signature.proxy.query') {
        return async (ctx: RouterContext) => {
          const { url, method = READ, headers, actorUri } = ctx.params || {};
          if (String(method).toUpperCase() !== READ || !isRemote(url)) return next(ctx);
          const log = ctx.service?.logger || logger || console;
          const jsonLdContext = headerOf(headers, 'jsonldcontext');
          const request = {
            url,
            signAs: localSigner(actorUri),
            accept: headerOf(headers, 'accept'),
            ...(jsonLdContext ? { jsonLdContext } : {})
          };

          if (settings.mode === 'shadow') {
            let direct: unknown;
            try {
              direct = await next(ctx);
            } catch (error) {
              shadowCompare(log, url, failureOf(error as { code?: unknown }), client.fetch(request));
              throw error;
            }
            shadowCompare(log, url, direct, client.fetch(request));
            return direct;
          }
          const result = { ...(await client.fetch(request)) };
          delete result.isText;
          if (result.unavailable) log.error(`[RemoteFetch] sidecar unreachable; read of ${url} refused`);
          return result;
        };
      }

      if (action.name === 'ldp.remote.getNetwork') {
        return async (ctx: RouterContext) => {
          const { resourceUri, accept, jsonContext } = ctx.params || {};
          const webId = ctx.params?.webId || ctx.meta?.webId || 'anon';
          // Reads made as a pod user go through signature.proxy.query (above).
          if (localSigner(webId) || !isRemote(resourceUri)) return next(ctx);
          const log = ctx.service?.logger || logger || console;
          const request = {
            url: resourceUri,
            signAs: null,
            accept,
            ...(jsonContext ? { jsonLdContext: JSON.stringify(jsonContext) } : {})
          };

          if (settings.mode === 'shadow') {
            const direct = next(ctx);
            direct.then(
              body => shadowCompare(log, resourceUri, { ok: true, status: 200, body }, client.fetch(request)),
              error => shadowCompare(log, resourceUri, failureOf(error as { code?: unknown }), client.fetch(request))
            );
            return direct;
          }

          const result = await client.fetch(request);
          if (!result.ok) {
            if (result.unavailable) log.error(`[RemoteFetch] sidecar unreachable; read of ${resourceUri} refused`);
            const { MoleculerError } = (require('moleculer') as typeof import('moleculer')).Errors;
            throw new MoleculerError(result.statusText || 'Remote fetch failed', result.status as number);
          }
          // Like SemApps: parsed JSON for its JSON-LD type, the document's text otherwise.
          if (result.isText) return result.body;
          return (accept || JSON_LD) === JSON_LD ? result.body : JSON.stringify(result.body);
        };
      }

      return next;
    }
  };
};
