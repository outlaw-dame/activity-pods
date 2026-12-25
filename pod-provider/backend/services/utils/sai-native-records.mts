/** Shared native SAI resource construction. Authority and storage admission
 * remain with the calling service; these functions perform no I/O. */
export function accessAuthorizationRecord({podOwner,appUri,agentUri,groupUri,dataAuthorizationUris,specialRightsUris}:
  {podOwner:unknown;appUri:unknown;agentUri:unknown;groupUri:unknown;dataAuthorizationUris:readonly unknown[];specialRightsUris:readonly unknown[]}) {
  return {type:'interop:AccessAuthorization','interop:grantedBy':podOwner,
    'interop:grantedWith':agentUri,'interop:grantedAt':new Date().toISOString(),
    'interop:grantee':appUri,'interop:hasAccessNeedGroup':groupUri,
    'interop:hasDataAuthorization':[...dataAuthorizationUris],'apods:hasSpecialRights':[...specialRightsUris]};
}
export function applicationRegistrationRecord({podOwner,appUri,agentUri,grantUris}:
  {podOwner:unknown;appUri:unknown;agentUri:unknown;grantUris:readonly unknown[]}) {
  const now=new Date().toISOString();
  return {type:'interop:ApplicationRegistration','interop:registeredBy':podOwner,
    'interop:registeredWith':agentUri,'interop:registeredAt':now,'interop:updatedAt':now,
    'interop:registeredAgent':appUri,'interop:hasAccessGrant':[...grantUris]};
}
