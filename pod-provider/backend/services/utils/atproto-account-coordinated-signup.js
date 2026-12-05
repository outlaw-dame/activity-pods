'use strict';

/**
 * Actual unified-account HTTP action -> trusted disposable coordinator.
 * A public user can supply an app ID and credentials, NEVER a reservation
 * fence, signed claim, approval Boolean or coordinator network destination.
 *
 * New account activation is still blocked in production. This acceptance
 * integration intentionally cannot return HTTP 201 until the existing
 * Solid/SAI/signed-CAR + hosted PDS post-seal verifier has been joined to
 * the same PostgreSQL completion compare-and-swap transaction.
 */
const crypto = require('node:crypto');
const {MoleculerError} = require('moleculer').Errors;
const {parseSecret,reserveCoordinatedDataset,assertDisposable}
  = require('./atproto-account-coordinator-client');

function deny(type,code=503){
  throw new MoleculerError('New account requires trusted coordinator reconciliation',
    code,type,{retryable:false});
}
const ALLOWED_PARAMS = new Set([
  'username','email','password','profile','solid','activitypub','atproto'
]);
const RESERVED_INPUT = Object.freeze([
  'datasetAdminTicket','accountCoordinatorTicket','accountCoordinatorAdmission','accountCoordinatorProof',
  'accountProvisioning','reservationId','fenceToken','dailyLimit',
  'requestFingerprint','issuer','signedTicket'
]);
function rejectUntrustedInput(params,normalized){
  if (!params || typeof params!=='object' ||
      RESERVED_INPUT.some(key=>Object.prototype.hasOwnProperty.call(params,key)) ||
      Object.keys(normalized).some(key=>!ALLOWED_PARAMS.has(key))) {
    deny('ACCOUNT_COORDINATOR_INPUT_DENIED',400);
  }
}
function fingerprint({api,appClientId,redirectUri,accountParams,protocols,env}){
  const secret=parseSecret(env.APODS_ACCOUNT_REQUEST_FINGERPRINT_KEY);
  const ordered=api.stableStringify({
    appClientId,redirectUri,account:accountParams,requestedProtocols:protocols
  });
  // Passwords must NEVER enter a fast, unkeyed SHA-256 stored request
  // fingerprint; the server-only key thwarts offline dictionary attacks.
  return crypto.createHmac('sha256',secret)
    .update('activitypods:durable-signup-fingerprint:v1\0','utf8')
    .update(ordered,'utf8').digest('hex');
}
// Shared provider-authenticated scope; do not let a caller inject a grant.
// Snapshot the exact challenge/origin/request binding before awaited work.
function prepareCoordinatedSignupGrant({ctx,api,env=process.env}){
  const accountParams=structuredClone(api.normalizeAccountCreateParams(ctx.params || {}));
  rejectUntrustedInput(ctx.params,accountParams);
  const headers=ctx.meta?.$headers || {};
  const appClientId=ctx.params?.appClientId;
  const redirectUri=ctx.params?.redirectUri;
  const headerIdempotencyKey = headers['idempotency-key'] ||
    headers['Idempotency-Key'];
  const bodyIdempotencyKey = ctx.params?.idempotencyKey;
  // Never let a valid header-bound verification silently override a
  // different body key: those would identify different durable requests.
  if (headerIdempotencyKey !== undefined &&
      bodyIdempotencyKey !== undefined &&
      headerIdempotencyKey !== bodyIdempotencyKey) {
    deny('ACCOUNT_COORDINATOR_IDEMPOTENCY_SCOPE_CONFLICT',400);
  }
  const idempotencyKey=headerIdempotencyKey||bodyIdempotencyKey;
  const protocols=api.requestedProtocolsFromAccountParams(accountParams);
  const requestFingerprint=fingerprint({
    api,appClientId,redirectUri,accountParams,protocols,env
  });
  // Broker.call is deliberately used rather than ctx.call; user-supplied
  // ctx.meta (HTTP headers, user identity, account routing) must not be
  // inherited by service-to-service calls, especially the signed claim.
  const scope=structuredClone({
      appClientId,
      authorization:headers.authorization||headers.Authorization||'',
      origin:headers.origin||headers.Origin||'',
      redirectUri,
      idempotencyKey,
      requestFingerprint,
      username:accountParams.username,
      email:accountParams.email,
      requestedProtocols:protocols,
      verification:ctx.params?.verification
    });
  const broker=ctx.broker;
  const authorize=async()=>{
    const grant=await broker.call('provider-capabilities.authorizeDurableAccountProvisioning',structuredClone(scope),
      {timeout:5000,retries:0,meta:{}});
    if(grant?.allowed!==true || grant?.approvedApp!==true ||
       grant?.verifiedUser!==true || grant?.appClientId!==appClientId ||
       grant?.username!==scope.username ||
       grant?.requestFingerprint!==requestFingerprint ||
       grant?.idempotencyKey!==idempotencyKey)deny('ACCOUNT_COORDINATOR_AUTHORITY_MISMATCH');
    return grant;
  };
  return {accountParams,appClientId,redirectUri,authorize};
}

async function coordinatedDisposableSignup({
  ctx,api,env=process.env,
  reserveImpl=reserveCoordinatedDataset, beginEnrollment, browserTransaction
}={}){
  assertDisposable(env);
  if (ctx.params?.browserSignupTransaction === true) {
    if (!browserTransaction || !beginEnrollment) deny('BROWSER_SIGNUP_UNAVAILABLE');
    const { browserSignupTransaction: mode, ...input } = ctx.params;
    if (mode !== true || Object.keys(input).some(k => !['username','email','password','profile'].includes(k))) {
      deny('BROWSER_SIGNUP_SCOPE_DENIED',400);
    }
    const account = api.normalizeAccountCreateParams(input);
    const { appClientId, redirectUri, bearer, consume } = browserTransaction;
    const headers = ctx.meta?.$headers || {};
    const fp = fingerprint({ api, appClientId, redirectUri, accountParams: account,
      protocols: api.requestedProtocolsFromAccountParams(account), env });
    let verified;
    try { verified = await consume({ cookie: headers.cookie, origin: headers.origin, fingerprint: fp }); }
    catch { deny('BROWSER_SIGNUP_TRANSACTION_REFUSED',403); }
    const privateContext = { broker: ctx.broker, params: { ...input, appClientId, redirectUri,
      idempotencyKey: verified.idempotencyKey,
      verification: { method: 'provider-signed', challengeToken: verified.challengeToken } },
      meta: { $headers: { authorization: 'Bearer ' + bearer, origin: headers.origin } } };
    const pending = await coordinatedDisposableSignup({ ctx: privateContext, api, env, reserveImpl, beginEnrollment });
    ctx.meta.$statusCode = privateContext.meta.$statusCode;
    ctx.meta.$responseHeaders = privateContext.meta.$responseHeaders;
    return pending;
  }
  const {accountParams,appClientId,redirectUri,authorize}=prepareCoordinatedSignupGrant({ctx,api,env});
  const grant=await authorize();

  // After this RPC is submitted, a lost acknowledgment could mean a
  // PostgreSQL reservation and signing fence have already committed.
  // Fail closed: NEVER repeat it with a new key or mint a second identity.
  let ticket,admission;
  try{
    const receipt=await reserveImpl({
      grant,username:accountParams.username,appClientId,env
    });
    ticket=receipt.ticket;
    admission=receipt.admission;
  }catch(error){
    if(error?.code==='ACCOUNT_COORDINATOR_CONFLICT') {
      deny('ACCOUNT_COORDINATOR_RECONCILIATION_REQUIRED',409);
    }
    deny('ACCOUNT_COORDINATOR_RECONCILIATION_REQUIRED');
  }

  let provisioned;
  try{
    // Ticket is an explicit operation parameter, never Moleculer ctx.meta.
    // Grant is non-secret policy evidence and is separately checked by the
    // unified-account service as in the existing internal integration.
    provisioned=await ctx.broker.call('unified-account.create',{
      ...accountParams,datasetAdminTicket:ticket,
      accountCoordinatorAdmission:admission
    },{
      meta:{accountProvisioning:grant},timeout:120000,retries:0
    });
  }catch(error){
    // The actual signup RPC may have created a WebID and a DID before its
    // transport failed. The PostgreSQL fence is intentionally retained.
    deny('ACCOUNT_COORDINATOR_RECONCILIATION_REQUIRED');
  }
  // An explicit process-local runtime may start enrollment. Browser input
  // cannot supply this callback or the authenticated coordinator receipt.
  if (typeof beginEnrollment === 'function') {
    try {
      const webId = provisioned?.webId;
      if (typeof webId !== 'string' || provisioned.canonicalAccountId !== webId ||
          provisioned.solid?.webId !== webId || provisioned.activitypub?.actorId !== webId ||
          provisioned.atproto?.repoInitialized !== true) {
        deny('ACCOUNT_COORDINATOR_IDENTITY_MISMATCH');
      }
      let enrollmentCookie;
      const pending = await beginEnrollment({
        reservationId: admission.reservationId, appClientId, redirectUri,
        username: accountParams.username, webId,
        setCookie(cookie) { enrollmentCookie = cookie; }
      });
      if (pending?.state !== 'awaiting_consent' || typeof enrollmentCookie !== 'string') {
        deny('ACCOUNT_ENROLLMENT_UNAVAILABLE');
      }
      ctx.meta.$responseHeaders = {
        ...ctx.meta.$responseHeaders, 'Set-Cookie': enrollmentCookie, 'Cache-Control': 'no-store'
      };
      ctx.meta.$statusCode = 202;
      return { state: 'awaiting_consent' };
    } catch {
      deny('ACCOUNT_COORDINATOR_RECONCILIATION_REQUIRED');
    }
  }
  // The current unified facade returns metadata, NOT the attested signed
  // CAR/hosted-PDS/Solid/SAI completion evidence and atomic PG seal.
  // No 201, replay token, or completed reservation may be fabricated.
  deny('ACCOUNT_COMPLETION_ATTESTATION_PENDING');
}
module.exports={coordinatedDisposableSignup,prepareCoordinatedSignupGrant,rejectUntrustedInput,fingerprint};
