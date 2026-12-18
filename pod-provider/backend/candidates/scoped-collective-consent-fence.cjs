'use strict';

/** Service-local capability for the existing native Group consent fence.
 * There is deliberately no general settings action, bootstrap, arbitrary
 * subject or external broker. The supplied storage executor must itself
 * enforce the separately credentialed settings boundary.
 */
const { CollectiveConsentFenceService: fence } = require('../services/collective-consent-fence.service.mts');
const { parseApprovedApps } = require('../services/utils/collective-access-policy.mts');
const TOKEN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
function deny() {
  throw Object.assign(Error('Scoped collective consent requires reconciliation'), {
    code: 'SCOPED_COLLECTIVE_CONSENT_REFUSED', retryable: false
  });
}
function exact(value, keys) {
  return value && Object.getPrototypeOf(value) === Object.prototype &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function makeScopedCollectiveConsentFence({ principal, app, assertCurrent, executeSettings } = {}) {
  if (typeof assertCurrent !== 'function' || typeof executeSettings !== 'function') deny();
  const subject = fence.consentSubject(principal, app);
  const binding = Object.freeze({ principal, app, subject });
  const tokens = new Set();
  let closed = false, poisoned = false, busy = false;
  const current = async () => {
    if (closed || poisoned || process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED !== 'true' ||
        !parseApprovedApps(process.env.PROVIDER_COLLECTIVES_APPROVED_APPS || '').includes(app)) deny();
    if (await assertCurrent(binding) !== true || closed || poisoned ||
        process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED !== 'true' ||
        !parseApprovedApps(process.env.PROVIDER_COLLECTIVES_APPROVED_APPS || '').includes(app)) deny();
  };
  // Only the native handler creates SPARQL. Caller parameters are reduced
  // to the fixed principal/app and, for finish, an issued single-use token.
  // No caller may pass query text or context metadata through the API.
  const call = async (action, params) => {
    if (!busy || !['triplestore.query', 'triplestore.update'].includes(action) ||
        !exact(params, ['dataset', 'webId', 'query']) ||
        params.dataset !== 'settings' || params.webId !== 'system' ||
        typeof params.query !== 'string' || Buffer.byteLength(params.query) > 16384) deny();
    await current();
    const result = await executeSettings(Object.freeze({
      ...binding, kind: action === 'triplestore.update' ? 'update' : 'query', query: params.query
    }));
    await current();
    return result;
  };
  async function run(method, params) {
    const begin = method === 'begin';
    const strict = !begin && params && Object.hasOwn(params, 'expectedRevision');
    if (closed || poisoned || busy || !exact(params, begin ? ['principal', 'app'] :
        strict ? ['principal', 'app', 'token', 'expectedRevision'] : ['principal', 'app', 'token']) ||
        (strict && (!Number.isSafeInteger(params.expectedRevision) || params.expectedRevision < 1)) ||
        params.principal !== principal || params.app !== app ||
        (begin ? tokens.size >= 4 : typeof params.token !== 'string' || !tokens.has(params.token))) deny();
    busy = true;
    const token = begin ? undefined : params.token;
    const expectedRevision = strict ? params.expectedRevision : undefined;
    // Consume the in-process capability BEFORE the mutation. A lost ACK
    // cannot trigger a second finish or an automatic cleanup.
    if (!begin) tokens.delete(token);
    try {
      await current();
      const result = await fence.actions[method].handler.call({ settings: { enabled: true } }, {
        params: begin ? { principal, app } : { principal, app, token, ...(strict ? { expectedRevision } : {}) }, call
      });
      await current();
      if (!result || !Number.isSafeInteger(result.revision) || result.revision < 1 ||
          !['blocked', 'stable'].includes(result.status)) deny();
      if (begin) {
        if (result.status !== 'blocked' || typeof result.token !== 'string' ||
            !TOKEN.test(result.token) || tokens.has(result.token)) deny();
        tokens.add(result.token);
        return Object.freeze({ token: result.token, revision: result.revision, status: result.status });
      }
      if (strict && (result.status !== 'stable' || result.revision !== expectedRevision)) deny();
      return Object.freeze({ revision: result.revision, status: result.status });
    } catch {
      // Preserve durable ambiguity for the existing reconciliation path.
      poisoned = true;
      deny();
    } finally { busy = false; }
  }
  return Object.freeze({
    begin: params => run('begin', params),
    finish: params => run('finish', params),
    close() { closed = true; tokens.clear(); }
  });
}
module.exports = { makeScopedCollectiveConsentFence };
