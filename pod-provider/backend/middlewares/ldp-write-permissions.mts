/**
 * LDP write permissions for HTTP requests: PUT, PATCH and DELETE on a resource or container, POST to a container.
 *
 * SemApps 1.3.6 checks reads in Node (WebAclMiddleware) but leaves the write checks of ldp.resource.put/patch/delete
 * to Fuseki's WebACL plugin, which only runs on "secure" datasets. Our Pods are plain TDB2 datasets
 * (services/core/dataset-provisioning.mts), so nothing refused a write: anyone could PATCH any resource, and anyone who
 * could read a resource could replace or delete it. SemApps fixed the same gap upstream by checking permissions in
 * Node (assemblee-virtuelle/semapps#1453, SemApps next); this is the equivalent on our 1.3.6 line, and it keeps
 * working after the move from Fuseki to Oxigraph, which has no permission layer at all.
 *
 * Scope: the LDP HTTP API (ldp.api.*). Internal service calls to ldp.resource.* keep their own rules; requests reach
 * this API with ctx.meta.webId set by authentication (the user, the application of a Solid-OIDC token, or 'anon').
 *
 * Rules (Web Access Control):
 *   - 'system' and the Pod owner writing in their own Pod (same rule as SemApps' read bypass) are allowed;
 *   - PUT, DELETE, and a PATCH that removes triples need acl:Write on the target;
 *   - POST to a container and a PATCH that only adds triples need acl:Append (acl:Write includes it);
 *   - everyone else, applications included, needs those rights in the WebACL graph (webacl.resource.hasRights,
 *     which also applies the container's default rights).
 *
 * On by default. APODS_LDP_WRITE_CHECKS=false turns it off (escape hatch only).
 */
import sparqljs from 'sparqljs';
import { isLegacyWholeRegistrationAuthorization } from '../services/utils/sai-v23-policy.mts';
import type { UpdateOperation } from 'sparqljs';
import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

type JsonRecord = Record<string, unknown>;
type Mode = 'write' | 'append';
interface WarnLogger {
  warn(message: string): void;
}
/** The parts of a Moleculer Context the middleware reads. */
interface WriteContext {
  params?: { body?: unknown; username?: string; slugParts?: unknown } | null;
  meta?: { webId?: string; parser?: unknown } | null;
  call: (action: string, params: JsonRecord) => Promise<unknown>;
  broker?: { logger?: WarnLogger } | null;
}
type ActionHandler = (ctx: WriteContext) => unknown;
/** The parts of a Moleculer action the middleware reads (an action of the SemApps ldp.api service). */
interface LdpApiAction {
  name: string;
  service: { getUriFromSlugParts(slugParts: unknown, username: unknown): string };
}
interface RightsAnswer {
  write?: unknown;
  append?: unknown;
}

const WRITE: Mode = 'write';
const APPEND: Mode = 'append';
const API_ACTIONS = new Set(['ldp.api.put', 'ldp.api.patch', 'ldp.api.delete', 'ldp.api.post']);

const parser = new sparqljs.Parser();

// A PATCH that only inserts needs Append. Anything else, including a body we cannot read, needs Write: the
// LDP API itself rejects malformed bodies afterwards, so refusing or demanding more here never widens access.
const modeForPatch = (ctx: WriteContext): Mode => {
  if (ctx.meta?.parser !== 'sparql' || typeof ctx.params?.body !== 'string') return WRITE;
  try {
    const parsed = parser.parse(ctx.params.body);
    if (parsed.type !== 'update' || !Array.isArray(parsed.updates) || parsed.updates.length === 0) return WRITE;
    const insertOnly = parsed.updates.every(
      (u: UpdateOperation & { updateType?: string; delete?: unknown[] }) =>
        u.updateType === 'insert' || (u.updateType === 'insertdelete' && (!u.delete || u.delete.length === 0))
    );
    return insertOnly ? APPEND : WRITE;
  } catch {
    return WRITE;
  }
};

export const requiredMode = (actionName: string, ctx: WriteContext): Mode => {
  switch (actionName) {
    case 'ldp.api.post':
      return APPEND;
    case 'ldp.api.patch':
      return modeForPatch(ctx);
    default:
      return WRITE;
  }
};

// Same rule as SemApps' WebAclMiddleware for reads: a WebID writing under its own Pod. The trailing slash keeps
// "bob" out of "bobby"'s Pod.
export const isOwnPod = (webId: string, uri: string) => uri === webId || uri.startsWith(`${webId}/`);

// Data authorizations recorded before container Append was provisioned (services/sai/data-authorizations.mts) gave an
// append-only application Append only on the contained resources (acl:default). For a POST to the container such a
// grant still counts: if one of the application's data authorizations in this Pod has acl:Append and registers this very
// container, the POST is allowed and the missing container right is added, so the next POST passes the WebACL check.
// Any failure here leaves the request refused.
const appendGrantedByDataAuthorization = async (
  ctx: WriteContext,
  {
    appUri,
    containerUri,
    username,
    action
  }: { appUri: string; containerUri: string; username: string; action: LdpApiAction }
) => {
  try {
    const podOwner = action.service.getUriFromSlugParts([], username);
    const authorizations = (await ctx.call('data-authorizations.getForApp', { appUri, podOwner })) as
      | (JsonRecord | null | undefined)[]
      | null
      | undefined;
    for (const authorization of authorizations || []) {
      if (!isLegacyWholeRegistrationAuthorization(authorization)) continue;
      const modes: unknown[] = ([] as unknown[]).concat(authorization?.['interop:accessMode'] || []);
      const shapeTreeUri = authorization?.['interop:registeredShapeTree'];
      if (!modes.includes('acl:Append') || !shapeTreeUri) continue;
      const registered = await ctx.call('data-registrations.getByShapeTree', { shapeTreeUri, podOwner });
      if (registered !== containerUri || authorization?.['interop:hasDataRegistration'] !== containerUri) continue;
      await ctx.call('webacl.resource.addRights', {
        resourceUri: containerUri,
        additionalRights: { user: { uri: appUri, append: true } },
        webId: 'system'
      });
      return true;
    }
  } catch (error) {
    (ctx.broker?.logger || console).warn(
      `[LdpWritePermissions] data authorization lookup failed: ${(error as Error).message}`
    );
  }
  return false;
};

export const LdpWritePermissionsMiddleware = ({
  enabled = process.env.APODS_LDP_WRITE_CHECKS !== 'false',
  logger
}: { enabled?: unknown; logger?: WarnLogger } = {}) => ({
  name: 'LdpWritePermissionsMiddleware',
  started(broker: { logger?: WarnLogger } | null | undefined) {
    if (!enabled) {
      (logger || broker?.logger || console).warn(
        '[LdpWritePermissions] APODS_LDP_WRITE_CHECKS=false: LDP writes over HTTP are NOT permission-checked'
      );
    }
  },
  localAction(next: ActionHandler, action: LdpApiAction) {
    if (!enabled || !API_ACTIONS.has(action.name)) return next;
    return async (ctx: WriteContext) => {
      const webId = ctx.meta?.webId || 'anon';
      if (webId === 'system') return next(ctx);

      const { username, slugParts } = ctx.params || {};
      const uri = action.service.getUriFromSlugParts(slugParts, username);
      if (webId !== 'anon' && isOwnPod(webId, uri)) return next(ctx);

      const mode = requiredMode(action.name, ctx);
      const rights = (await ctx.call('webacl.resource.hasRights', {
        resourceUri: uri,
        rights: mode === WRITE ? { write: true } : { write: true, append: true },
        webId
      })) as RightsAnswer | null | undefined;
      let allowed = mode === WRITE ? rights?.write === true : rights?.write === true || rights?.append === true;
      if (!allowed && action.name === 'ldp.api.post' && webId !== 'anon' && username) {
        allowed = await appendGrantedByDataAuthorization(ctx, { appUri: webId, containerUri: uri, username, action });
      }
      if (!allowed) {
        throw new MoleculerError(
          `Forbidden: ${mode === WRITE ? 'acl:Write' : 'acl:Append'} is required`,
          403,
          'ACCESS_DENIED'
        );
      }
      return next(ctx);
    };
  }
});
