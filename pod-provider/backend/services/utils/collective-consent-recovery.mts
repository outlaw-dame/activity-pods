// Offline, operator-only reset of abandoned SAI mutation markers. This module
// MUST NOT be exposed as an HTTP or Moleculer action. Administrators must first
// stop *all* Pod provider writers and keep the G1 release fuse closed.
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

// collective-consent-fence.service is still CommonJS. require() reads its exports however they are written; a named
// ESM import would depend on Node spotting them in its `module.exports.x = ...` assignments.
const require = createRequire(import.meta.url);
const { consentSubject } = require('../collective-consent-fence.service.js') as {
  consentSubject: (principal: unknown, app: unknown) => string;
};

const NS = 'http://activitypods.org/ns/core#';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;

export interface RecoveryRequest {
  principal: unknown;
  app: unknown;
  expectedRevision: unknown;
  nonce: unknown;
}
export interface ValidatedRecoveryRequest {
  subject: string;
  current: number;
  nonce: string;
}

function revision(value: unknown): number {
  if (!Number.isSafeInteger(value) || (value as number) < 1 || (value as number) >= Number.MAX_SAFE_INTEGER) {
    throw new TypeError('Expected a positive, safe consent revision');
  }
  return value as number;
}
export function validateRequest({ principal, app, expectedRevision, nonce }: RecoveryRequest): ValidatedRecoveryRequest {
  const subject = consentSubject(principal, app);
  const current = revision(expectedRevision);
  if (typeof nonce !== 'string' || !UUID.test(nonce)) {
    throw new TypeError('A unique random v4 recovery nonce is required');
  }
  return { subject, current, nonce };
}
export function queryState(principal: unknown, app: unknown): string {
  const subject = consentSubject(principal, app);
  return 'PREFIX apods: <' + NS + '>\n' +
    'SELECT ?revision ?status ?pending ?recovery WHERE { ' + subject +
    ' apods:collectiveConsentRevision ?revision ; apods:collectiveConsentStatus ?status . ' +
    'OPTIONAL { ' + subject + ' apods:collectivePendingMutation ?pending . } ' +
    'OPTIONAL { ' + subject + ' apods:collectiveRecoveryNonce ?recovery . } }';
}
export function resetQuery(input: RecoveryRequest): string {
  const { subject: s, current, nonce } = validateRequest(input);
  // beginQuery writes xsd:integer revision literals, not RDF strings.
  // SPARQL numeric syntax is required for a real CAS match on Fuseki.
  const from = String(current);
  const to = String(current + 1);
  const marker = JSON.stringify(nonce);
  return 'PREFIX apods: <' + NS + '>\n' +
    'DELETE { ' + s + ' apods:collectivePendingMutation ?pending ; ' +
    'apods:collectiveConsentRevision ' + from + ' . }\n' +
    'INSERT { ' + s + ' apods:collectiveConsentRevision ' + to + ' ; ' +
    'apods:collectiveRecoveryNonce ' + marker + ' . }\n' +
    'WHERE { ' + s + ' apods:collectiveConsentStatus "blocked" ; ' +
    'apods:collectiveConsentRevision ' + from + ' ; ' +
    'apods:collectivePendingMutation ?pending . ' +
    'FILTER NOT EXISTS { ' + s + ' apods:collectiveRecoveryNonce ' + marker + ' . } }';
}
export function freshNonce(): string {
  return crypto.randomUUID();
}
