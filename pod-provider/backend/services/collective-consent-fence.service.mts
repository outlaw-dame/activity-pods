/**
 * Deny-first half of the Group/SAI bridge.
 *
 * A successful SAI mutation PRE-hook must first persist a pending marker in the
 * provider's settings dataset. This service deliberately has no "grant" action:
 * re-enabling Group reservations without a complete, serialized reconciliation
 * protocol would recreate the SAI/Fuseki race. A blocked row always denies.
 *
 * Disabled by default while the full SAI mutation surface is audited.
 */
import crypto from 'node:crypto';
import moleculer from 'moleculer';
import { assertLiveCollectiveConsent, parseApprovedApps } from './utils/collective-access-policy.mts';

/** A provider-signed bootstrap grant. */
interface BootstrapGrant {
  purpose?: unknown;
  principal?: unknown;
  app?: unknown;
  issuedAt?: unknown;
  expiresAt?: unknown;
  mac?: unknown;
}
/** A row of a SPARQL SELECT answer. */
type SparqlRow = Record<string, unknown> | null | undefined;
/** The parameters of the actions. */
interface CollectiveConsentFenceParams {
  principal: string;
  app: string;
  token: string;
  expectedRevision?: number;
  grant?: BootstrapGrant;
}
/** The parts of a Moleculer Context the actions use. */
interface CollectiveConsentFenceContext {
  params: CollectiveConsentFenceParams;
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service the actions use. */
interface CollectiveConsentFenceServiceThis {
  settings: { enabled: boolean; bootstrapEnabled: boolean; bootstrapSecret: string; approvedApps: string[] };
}

const { MoleculerError } = moleculer.Errors;

const NS = 'http://activitypods.org/ns/core#';
const PREFIX = 'urn:apods:collective-consent:';
const RIGHT = 'apods:CreateGroup';

function invalid() {
  return new MoleculerError('COLLECTIVE_INVALID_CONSENT_IDENTITY', 400, 'COLLECTIVE_INVALID_CONSENT_IDENTITY');
}

function httpsUri(raw: unknown, fragment: boolean) {
  // eslint-disable-next-line no-control-regex -- Deliberately match individual control or ignorable code points at this input boundary.
  if (typeof raw !== 'string' || raw.length > 2048 || /[\u0000-\u0020\u007f\\]/u.test(raw)) throw invalid();
  let uri: URL;
  try {
    uri = new URL(raw);
  } catch {
    throw invalid();
  }
  if (
    uri.protocol !== 'https:' ||
    uri.href !== raw ||
    uri.username ||
    uri.password ||
    uri.search ||
    (!fragment && uri.hash)
  )
    throw invalid();
  return raw;
}

function subject(principal: unknown, app: unknown) {
  const person = httpsUri(principal, true);
  const client = httpsUri(app, false);
  const hash = crypto
    .createHash('sha256')
    .update(JSON.stringify([person, client, RIGHT]))
    .digest('hex');
  return '<' + PREFIX + hash + '>';
}

function stateQuery(principal: unknown, app: unknown) {
  const s = subject(principal, app);
  return (
    'PREFIX apods: <' +
    NS +
    '>\n' +
    'SELECT ?revision ?status WHERE { ' +
    s +
    ' apods:collectiveConsentRevision ?revision ; apods:collectiveConsentStatus ?status . } LIMIT 2'
  );
}

const TOKEN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;

const BOOTSTRAP_PURPOSE = 'provider.collective.consent.bootstrap.v1';
function assertBootstrapGrant(
  grant: BootstrapGrant | null | undefined,
  secret: string,
  principal: unknown,
  app: unknown,
  now = Date.now()
) {
  if (!secret || Buffer.byteLength(secret) < 32) {
    throw new MoleculerError('COLLECTIVE_BOOTSTRAP_DISABLED', 503, 'COLLECTIVE_BOOTSTRAP_DISABLED');
  }
  const valid =
    grant &&
    grant.purpose === BOOTSTRAP_PURPOSE &&
    grant.principal === principal &&
    grant.app === app &&
    Number.isSafeInteger(grant.issuedAt) &&
    Number.isSafeInteger(grant.expiresAt) &&
    (grant.issuedAt as number) <= now + 10000 &&
    (grant.expiresAt as number) >= now &&
    (grant.expiresAt as number) > (grant.issuedAt as number) &&
    (grant.expiresAt as number) - (grant.issuedAt as number) <= 60000 &&
    typeof grant.mac === 'string' &&
    /^[0-9a-f]{64}$/u.test(grant.mac);
  if (!valid) throw new MoleculerError('COLLECTIVE_BOOTSTRAP_UNAUTHORIZED', 403, 'COLLECTIVE_BOOTSTRAP_UNAUTHORIZED');
  const fields = [BOOTSTRAP_PURPOSE, principal, app, grant!.issuedAt, grant!.expiresAt];
  const mac = crypto.createHmac('sha256', secret).update(JSON.stringify(fields)).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(grant!.mac as string, 'ascii'), Buffer.from(mac, 'ascii'))) {
    throw new MoleculerError('COLLECTIVE_BOOTSTRAP_UNAUTHORIZED', 403, 'COLLECTIVE_BOOTSTRAP_UNAUTHORIZED');
  }
}
function bootstrapQuery(principal: unknown, app: unknown) {
  const s = subject(principal, app);
  // Only a virgin ledger can be bootstrapped. Any prior revoke, crashed
  // mutation or completed token makes it permanently ineligible.
  return (
    'PREFIX apods: <' +
    NS +
    '>\n' +
    'INSERT { ' +
    s +
    ' apods:collectiveConsentRevision "1" ; ' +
    'apods:collectiveConsentStatus "stable" . }\n' +
    'WHERE { FILTER NOT EXISTS { ' +
    s +
    ' ?existing ?value . } }'
  );
}

function beginQuery(principal: unknown, app: unknown, token: string) {
  const s = subject(principal, app);
  const t = JSON.stringify(token);
  return (
    'PREFIX apods: <' +
    NS +
    '>\n' +
    'PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>\n' +
    'DELETE { ' +
    s +
    ' apods:collectiveConsentRevision ?oldRevision ; ' +
    'apods:collectiveConsentStatus ?oldStatus . }\n' +
    'INSERT { ' +
    s +
    ' apods:collectiveConsentRevision ?nextRevision ; ' +
    'apods:collectiveConsentStatus "blocked" ; apods:collectivePendingMutation ' +
    t +
    ' . }\n' +
    'WHERE { OPTIONAL { ' +
    s +
    ' apods:collectiveConsentRevision ?oldRevision ; ' +
    'apods:collectiveConsentStatus ?oldStatus . } ' +
    'BIND(IF(BOUND(?oldRevision), xsd:integer(?oldRevision) + 1, 1) AS ?nextRevision) }'
  );
}

function pendingQuery(principal: unknown, app: unknown, token: string) {
  const s = subject(principal, app);
  return (
    'PREFIX apods: <' +
    NS +
    '>\n' +
    'SELECT ?revision ?status WHERE { ' +
    s +
    ' apods:collectiveConsentRevision ?revision ; ' +
    'apods:collectiveConsentStatus ?status ; ' +
    'apods:collectivePendingMutation ' +
    JSON.stringify(token) +
    ' . } LIMIT 2'
  );
}

function completeQuery(principal: unknown, app: unknown, token: string, receipt: string, expectedRevision?: number) {
  const s = subject(principal, app);
  const t = JSON.stringify(token);
  const r = JSON.stringify(receipt);
  // For an outer registration fence, compare the revision and sole pending
  // token inside the SAME dataset transaction as its consumption.
  // Never interpolate a caller-supplied string as SPARQL.
  if (expectedRevision !== undefined && (!Number.isSafeInteger(expectedRevision) || expectedRevision < 1)) throw invalid();
  const guard = expectedRevision === undefined ? '' :
    s + ' apods:collectiveConsentRevision ?expected ; apods:collectiveConsentStatus "blocked" . ' +
    'FILTER(?expected = ' + expectedRevision + ') ' +
    'FILTER NOT EXISTS { ' + s + ' apods:collectiveConsentRevision ?otherRevision . FILTER(!sameTerm(?expected, ?otherRevision)) } ' +
    'FILTER NOT EXISTS { ' + s + ' apods:collectiveConsentStatus ?otherStatus . FILTER(!sameTerm(?otherStatus, "blocked")) } ' +
    'FILTER NOT EXISTS { ' + s + ' apods:collectivePendingMutation ?otherToken . FILTER(!sameTerm(?otherToken, ' + t + ')) } ';
  // Keep a one-update-only proof that THIS invocation removed a pending
  // mutation. A historical completedMutation alone must never restore stable:
  // after offline recovery it remains as audit evidence, and replaying finish
  // must not undo the operator's deny-first recovery.
  //
  // Fuseki executes this semicolon-separated SPARQL update in one dataset
  // transaction. The short-lived completionReady marker is removed regardless
  // of whether other mutations remain pending.
  return (
    'PREFIX apods: <' +
    NS +
    '>\n' +
    'DELETE { ' +
    s +
    ' apods:collectivePendingMutation ' +
    t +
    ' . }\n' +
    'INSERT { ' +
    s +
    ' apods:collectiveCompletedMutation ' +
    t +
    ' ; apods:collectiveFinishReceipt ' +
    r +
    ' ; apods:collectiveCompletionReady ' +
    t +
    ' . }\n' +
    'WHERE { ' +
    s +
    ' apods:collectivePendingMutation ' +
    t +
    ' . ' + guard + '};\n' +
    'DELETE { ' +
    s +
    ' apods:collectiveConsentStatus "blocked" ; ' +
    'apods:collectiveCompletionReady ' +
    t +
    ' . }\n' +
    'INSERT { ' +
    s +
    ' apods:collectiveConsentStatus "stable" . }\n' +
    'WHERE { ' +
    s +
    ' apods:collectiveCompletionReady ' +
    t +
    ' ; apods:collectiveFinishReceipt ' + r +
    ' ; apods:collectiveConsentStatus "blocked" . ' +
    'FILTER NOT EXISTS { ' +
    s +
    ' apods:collectivePendingMutation ?other . } };\n' +
    'DELETE { ' + s + ' apods:collectiveCompletionReady ' + t + ' . } ' +
    'WHERE { ' + s + ' apods:collectiveCompletionReady ' + t +
    ' ; apods:collectiveFinishReceipt ' + r + ' . }'
  );
}

function completedQuery(principal: unknown, app: unknown, token: string, receipt: string) {
  const s = subject(principal, app);
  return (
    'PREFIX apods: <' +
    NS +
    '>\n' +
    'SELECT ?revision ?status WHERE { ' +
    s +
    ' apods:collectiveCompletedMutation ' +
    JSON.stringify(token) +
    ' ; ' +
    'apods:collectiveFinishReceipt ' +
    JSON.stringify(receipt) +
    ' ; ' +
    'apods:collectiveConsentRevision ?revision ; ' +
    'apods:collectiveConsentStatus ?status . ' +
    'FILTER NOT EXISTS { ' +
    s +
    ' apods:collectivePendingMutation ' +
    JSON.stringify(token) +
    ' . } } LIMIT 2'
  );
}

function ensureRevision(rows: unknown, status?: string) {
  if (
    !Array.isArray(rows) ||
    rows.length !== 1 ||
    (status && readBinding(rows[0], 'status') !== status) ||
    !['blocked', 'stable'].includes(readBinding(rows[0], 'status') as string) ||
    !/^[1-9][0-9]*$/u.test(String(readBinding(rows[0], 'revision'))) ||
    !Number.isSafeInteger(Number(readBinding(rows[0], 'revision')))
  ) {
    throw new MoleculerError('COLLECTIVE_CONSENT_FENCE_UNVERIFIED', 503, 'COLLECTIVE_CONSENT_FENCE_UNVERIFIED');
  }
  return {
    status: readBinding((rows as SparqlRow[])[0], 'status'),
    revision: Number(readBinding((rows as SparqlRow[])[0], 'revision'))
  };
}

function readBinding(row: SparqlRow, key: string) {
  const value = row?.[key] as string | { value?: unknown } | undefined;
  return typeof value === 'string' ? value : value?.value;
}

export const CollectiveConsentFenceService = {
  name: 'collective-consent-fence',
  settings: {
    enabled: process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED === 'true',
    bootstrapEnabled: process.env.PROVIDER_COLLECTIVES_CONSENT_BOOTSTRAP_ENABLED === 'true',
    bootstrapSecret: process.env.PROVIDER_COLLECTIVES_BOOTSTRAP_SECRET || '',
    approvedApps: parseApprovedApps(process.env.PROVIDER_COLLECTIVES_APPROVED_APPS || '')
  },
  actions: {
    bootstrap: {
      params: {
        principal: 'string|min:1',
        app: 'string|min:1',
        grant: { type: 'object', strict: false }
      },
      async handler(this: CollectiveConsentFenceServiceThis, ctx: CollectiveConsentFenceContext) {
        if (
          !this.settings.enabled ||
          !this.settings.bootstrapEnabled ||
          process.env.PROVIDER_COLLECTIVES_API_ENABLED === 'true' ||
          process.env.PROVIDER_COLLECTIVES_RESERVATIONS_ENABLED === 'true'
        ) {
          throw new MoleculerError('COLLECTIVE_BOOTSTRAP_DISABLED', 503, 'COLLECTIVE_BOOTSTRAP_DISABLED');
        }
        const { principal, app } = ctx.params;
        subject(principal, app); // Strictly validate before crypto or storage.
        assertBootstrapGrant(ctx.params.grant, this.settings.bootstrapSecret, principal, app);
        await assertLiveCollectiveConsent(ctx, {
          principal,
          app,
          operation: 'reserve',
          approvedApps: this.settings.approvedApps
        });
        // No SELECT-then-INSERT race: this conditional update and all mutation
        // markers are in the same TDB2 settings dataset.
        await ctx.call('triplestore.update', {
          dataset: 'settings',
          webId: 'system',
          query: bootstrapQuery(principal, app)
        });
        const rows = await ctx.call('triplestore.query', {
          dataset: 'settings',
          webId: 'system',
          query: stateQuery(principal, app)
        });
        const state = ensureRevision(rows, 'stable');
        if (state.revision !== 1) {
          throw new MoleculerError('COLLECTIVE_BOOTSTRAP_CONFLICT', 409, 'COLLECTIVE_BOOTSTRAP_CONFLICT');
        }
        await assertLiveCollectiveConsent(ctx, {
          principal,
          app,
          operation: 'reserve',
          approvedApps: this.settings.approvedApps
        });
        return state;
      }
    },
    begin: {
      params: { principal: 'string|min:1', app: 'string|min:1' },
      async handler(this: CollectiveConsentFenceServiceThis, ctx: CollectiveConsentFenceContext) {
        if (!this.settings.enabled) {
          throw new MoleculerError('COLLECTIVE_CONSENT_BRIDGE_DISABLED', 503, 'COLLECTIVE_CONSENT_BRIDGE_DISABLED');
        }
        const { principal, app } = ctx.params;
        const token = crypto.randomUUID();
        await ctx.call('triplestore.update', {
          dataset: 'settings',
          webId: 'system',
          query: beginQuery(principal, app, token)
        });
        const rows = await ctx.call('triplestore.query', {
          dataset: 'settings',
          webId: 'system',
          query: pendingQuery(principal, app, token)
        });
        return { token, ...ensureRevision(rows, 'blocked') };
      }
    },
    finish: {
      params: { principal: 'string|min:1', app: 'string|min:1', token: 'string', expectedRevision: { type: 'number', integer: true, min: 1, optional: true } },
      async handler(this: CollectiveConsentFenceServiceThis, ctx: CollectiveConsentFenceContext) {
        if (!this.settings.enabled) {
          throw new MoleculerError('COLLECTIVE_CONSENT_BRIDGE_DISABLED', 503, 'COLLECTIVE_CONSENT_BRIDGE_DISABLED');
        }
        const { principal, app, token, expectedRevision } = ctx.params;
        if (!TOKEN.test(token))
          throw new MoleculerError('COLLECTIVE_INVALID_MUTATION_TOKEN', 400, 'COLLECTIVE_INVALID_MUTATION_TOKEN');
        const receipt = crypto.randomUUID();
        await ctx.call('triplestore.update', {
          dataset: 'settings',
          webId: 'system',
          query: completeQuery(principal, app, token, receipt, expectedRevision)
        });
        const rows = await ctx.call('triplestore.query', {
          dataset: 'settings',
          webId: 'system',
          query: completedQuery(principal, app, token, receipt)
        });
        const state = ensureRevision(rows, expectedRevision === undefined ? undefined : 'stable');
        if (expectedRevision !== undefined && state.revision !== expectedRevision) throw invalid();
        return state;
      }
    }
  },
  consentSubject: subject,
  _test: {
    subject,
    stateQuery,
    beginQuery,
    completeQuery,
    pendingQuery,
    completedQuery,
    bootstrapQuery,
    assertBootstrapGrant
  }
};

// Moleculer's service loader reads the default export.
export default CollectiveConsentFenceService;
