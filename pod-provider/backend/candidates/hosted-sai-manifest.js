'use strict';

const { createHash } = require('node:crypto');

// Transient, provider-resolved permission projection, not a second registry.
// A trusted resolver must resolve and validate JSON-LD contexts, application
// identity, OIDC metadata, Shape Trees and SHACL before supplying this data.
// Never use an arbitrary browser body as the resolver. The native composition
// must consume this exact projection, not re-fetch permission semantics.
function refuse() {
  throw Object.assign(new Error('Hosted application permission manifest refused'), {
    code: 'ENROLLMENT_REQUIREMENTS_INVALID', retryable: false
  });
}
function record(value, keys) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype ||
      Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) refuse();
}
function uri(value, fragment = false, rdfClass = false) {
  if (typeof value !== 'string' || value.length > 2048 || /[\s<>"{}|^`\\]/u.test(value)) refuse();
  let parsed;
  try { parsed = new URL(value); } catch { refuse(); }
  // RDF class identifiers are not network fetch destinations: common FOAF
  // and other vocabularies legitimately use http: IRIs. Documents remain HTTPS.
  if ((!rdfClass && parsed.protocol !== 'https:') ||
      (rdfClass && !['http:', 'https:'].includes(parsed.protocol)) || parsed.href !== value || parsed.username ||
      parsed.password || (!fragment && parsed.hash)) refuse();
  return value;
}
function list(value, max, convert) {
  if (!Array.isArray(value) || value.length > max) refuse();
  const result = [];
  for (let i = 0; i < value.length; i++) {
    if (!Object.hasOwn(value, i)) refuse();
    result.push(convert(value[i]));
  }
  return result;
}
function unique(values) {
  if (new Set(values).size !== values.length) refuse();
  return values.sort();
}
function freeze(value) {
  if (value && typeof value === 'object') {
    for (const item of Object.values(value)) freeze(item);
    Object.freeze(value);
  }
  return value;
}
function normalizeHostedManifest(input, { appUri, returnUri } = {}) {
  record(input, ['appUri', 'clientId', 'callbackUri', 'redirectUris', 'groups']);
  const app = uri(input.appUri), clientId = uri(input.clientId), callbackUri = uri(input.callbackUri);
  if (app !== clientId || (appUri !== undefined && app !== appUri) ||
      (returnUri !== undefined && callbackUri !== returnUri)) refuse();
  const redirectUris = unique(list(input.redirectUris, 32, v => uri(v)));
  if (!redirectUris.includes(callbackUri) || new URL(callbackUri).origin !== new URL(app).origin) refuse();
  const all = [], groupIds = [], needs = [], required = [], optional = [];
  const shapeDefinitions = new Map(), classTrees = new Map();
  const modes = new Set(['acl:Read','acl:Append','acl:Write','acl:Control']);
  const groups = list(input.groups, 32, group => {
    record(group, ['uri','necessity','rights','needs']);
    const groupUri = uri(group.uri, true);
    if (!['required','optional'].includes(group.necessity)) refuse();
    const rights = unique(list(group.rights, 128, value => {
      if (typeof value !== 'string' || !/^apods:[A-Za-z][A-Za-z0-9]{0,63}$/u.test(value)) refuse();
      return value;
    }));
    const data = list(group.needs, 128, need => {
      record(need, ['uri','shapeTreeUri','shapeUri','classUri','accessModes','scope']);
      // The current native v2.1 implementation grants All for a Shape Tree.
      // Never silently translate a narrower v2.3 scope into that wider grant.
      if (need.scope !== 'interop:All') refuse();
      const accessModes = unique(list(need.accessModes, 4, mode => {
        if (!modes.has(mode)) refuse();
        return mode;
      }));
      if (!accessModes.length) refuse();
      const item = { uri: uri(need.uri, true), shapeTreeUri: uri(need.shapeTreeUri, true),
        shapeUri: uri(need.shapeUri, true), classUri: uri(need.classUri, true, true),
        accessModes, scope: need.scope };
      const definition = JSON.stringify([item.shapeUri, item.classUri]);
      if (shapeDefinitions.has(item.shapeTreeUri) && shapeDefinitions.get(item.shapeTreeUri) !== definition) refuse();
      // v2.1 data registration paths derive from class and are bound to one
      // Shape Tree. Don't silently alias distinct trees onto one container.
      if (classTrees.has(item.classUri) && classTrees.get(item.classUri) !== item.shapeTreeUri) refuse();
      shapeDefinitions.set(item.shapeTreeUri, definition); classTrees.set(item.classUri, item.shapeTreeUri);
      needs.push(item.uri);
      if (needs.length > 128) refuse();
      return item;
    }).sort((a,b) => a.uri < b.uri ? -1 : a.uri > b.uri ? 1 : 0);
    const ids = [...rights, ...data.map(n => n.uri)];
    if (!ids.length) refuse();
    groupIds.push(groupUri); all.push(...ids);
    if (all.length > 128) refuse();
    (group.necessity === 'required' ? required : optional).push(...ids);
    return { uri: groupUri, necessity: group.necessity, rights, needs: data };
  }).sort((a,b) => a.uri < b.uri ? -1 : a.uri > b.uri ? 1 : 0);
  if (all.length > 128 || new Set(all).size !== all.length ||
      new Set(groupIds).size !== groupIds.length ||
      new Set([app,...groupIds,...needs]).size !== 1+groupIds.length+needs.length) refuse();
  const manifest = { appUri: app, clientId, callbackUri, redirectUris, groups };
  const bytes = JSON.stringify(manifest);
  if (Buffer.byteLength(bytes) > 65536) refuse();
  const revision = createHash('sha256').update('paper:hosted-sai-manifest:v1\0').update(bytes).digest('hex');
  return freeze({ manifest, requirements: { required: required.sort(), optional: optional.sort(), revision } });
}
function assertHostedSelection(approved, { appUri, acceptedAccessNeeds, acceptedSpecialRights } = {}) {
  record(approved, ['manifest','requirements']);
  const snapshot = normalizeHostedManifest(approved.manifest, { appUri });
  record(approved.requirements, ['required','optional','revision']);
  if (JSON.stringify(snapshot.requirements) !== JSON.stringify(approved.requirements)) refuse();
  const data = unique(list(acceptedAccessNeeds, 128, v => uri(v, true)));
  const rights = unique(list(acceptedSpecialRights, 128, v => {
    if (typeof v !== 'string' || !/^apods:[A-Za-z][A-Za-z0-9]{0,63}$/u.test(v)) refuse();
    return v;
  }));
  const chosen = [...data,...rights];
  const {required,optional} = snapshot.requirements;
  if (required.some(v => !chosen.includes(v)) ||
      chosen.some(v => !required.includes(v) && !optional.includes(v))) refuse();
  return snapshot;
}
// The currently qualified canonical receipt has one required capability-only
// Group grant, not a general-purpose SAI grant. Keep this restriction shared
// by hosted registration and independent attestation.
const HOSTED_GROUP_RIGHTS = Object.freeze(['apods:CreateGroup','apods:ManageMembers','apods:ReadGroups']);
function assertHostedGroupApproval(approved, selection) {
  const snapshot = assertHostedSelection(approved, selection);
  const {groups} = snapshot.manifest;
  if (groups.length !== 1 || groups[0].necessity !== 'required' ||
      groups[0].needs.length !== 0 || selection.acceptedAccessNeeds.length !== 0 ||
      JSON.stringify(groups[0].rights) !== JSON.stringify(HOSTED_GROUP_RIGHTS) ||
      new URL(groups[0].uri).origin !== new URL(snapshot.manifest.appUri).origin ||
      new URL(groups[0].uri).search || new URL(groups[0].uri).hash) refuse();
  return snapshot;
}
module.exports = { normalizeHostedManifest, assertHostedSelection, assertHostedGroupApproval, HOSTED_GROUP_RIGHTS };
