const { SidecarRemoteFetch, readRemoteFetchSettings } = require('../utils/sidecar-remote-fetch.mts');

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

const originOf = value => {
  try {
    return new URL(value).origin;
  } catch {
    return null;
  }
};

const headerOf = (headers, name) => {
  if (!headers || typeof headers !== 'object') return undefined;
  if (typeof headers.get === 'function') return headers.get(name) || undefined;
  const key = Object.keys(headers).find(candidate => candidate.toLowerCase() === name);
  const value = key === undefined ? undefined : headers[key];
  return typeof value === 'string' && value ? value : undefined;
};

// A direct read that threw, in the shape the comparison uses.
const failureOf = error => ({ ok: false, status: Number.isInteger(error?.code) ? error.code : 502 });

const summarize = result =>
  result && typeof result === 'object' ? { ok: Boolean(result.ok), status: result.status } : { ok: false };

const RemoteFetchRouterMiddleware = ({ baseUrl, settings: settingsOverride, client: clientOverride, logger } = {}) => {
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
  const client =
    clientOverride ||
    (configured
      ? new SidecarRemoteFetch({ endpoint: settings.endpoint, token: settings.token, timeoutMs: settings.timeoutMs })
      : {
          fetch: async () => ({ ok: false, status: 502, statusText: 'remote-fetch-misconfigured', unavailable: true })
        });

  const isRemote = url => {
    const origin = originOf(url);
    return Boolean(origin) && origin !== baseOrigin && /^https?:/.test(origin);
  };
  const localSigner = actorUri => (actorUri && originOf(actorUri) === baseOrigin ? actorUri : null);

  const shadowCompare = (log, url, direct, viaSidecar) => {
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
    localAction(next, action) {
      if (!enabled) return next;

      if (action.name === 'signature.proxy.query') {
        return async ctx => {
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
            let direct;
            try {
              direct = await next(ctx);
            } catch (error) {
              shadowCompare(log, url, failureOf(error), client.fetch(request));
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
        return async ctx => {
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
              error => shadowCompare(log, resourceUri, failureOf(error), client.fetch(request))
            );
            return direct;
          }

          const result = await client.fetch(request);
          if (!result.ok) {
            if (result.unavailable) log.error(`[RemoteFetch] sidecar unreachable; read of ${resourceUri} refused`);
            const { MoleculerError } = require('moleculer').Errors;
            throw new MoleculerError(result.statusText || 'Remote fetch failed', result.status);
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

module.exports = RemoteFetchRouterMiddleware;
