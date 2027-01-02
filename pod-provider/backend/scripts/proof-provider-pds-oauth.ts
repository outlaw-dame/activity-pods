'use strict';
/**
 * Real provider OAuth/DPoP + Redis 8.2 resource authorization proof.
 * Uses ACTUAL oauth-token.introspectAccessToken, oauth-dpop-nonce.verifyProof
 * and oauth-consent.get. The canonical PG grant is a fixture; the separate
 * signed PG18 writer proof owns concurrent SQL/revocation verification.
 */
const assert: typeof import('node:assert/strict') = require('node:assert/strict');
const crypto: typeof import('node:crypto') = require('node:crypto');
const http: typeof import('node:http') = require('node:http');
const Redis: typeof import('ioredis') = require('ioredis');
const { SignJWT, generateKeyPair, exportJWK } = require('jose');
const { OauthTokenService: oauthToken } = require('../services/oauth/oauth-token.service.mts');
const { OauthDpopNonceService: oauthDpop } = require('../services/oauth/oauth-dpop-nonce.service.mts');
const { OauthConsentService: oauthConsent } = require('../services/oauth/oauth-consent.service.mts');
const { pathToFileURL }: typeof import('node:url') = require('node:url');
const { resolve }: typeof import('node:path') = require('node:path');

/** A DPoP proof's signing inputs; the defaults are the approved client's key and request. */
interface SignOptions {
  token: string;
  proofNonce: string | null | undefined;
  proofKey?: unknown;
  jwk?: Record<string, unknown>;
  endpoint?: string;
  verb?: string;
  accessHash?: string;
  id?: string;
}
/** The nonce service's state object, with consumeNonce bound to it once created. */
interface DpopState {
  redis: import('ioredis');
  settings: Record<string, unknown>;
  consumeNonce?: (params: { audience: string; nonce: string }) => Promise<unknown>;
}
/** The XRPC response fields this proof reads. */
interface XrpcBody {
  error?: string;
  commit?: { cid: string };
  [key: string]: unknown;
}
/** A service error or a thrown value with an error code. */
type CodedError = { type?: string; code?: string; name?: string; message?: string } | null | undefined;
const repo = process.env.ATPROTO_PDS_OAUTH_REDIS_URL || '';
if (
  process.env.NODE_ENV !== 'test' ||
  process.env.ATPROTO_REPO_PROOF_DISPOSABLE !== 'confirmed' ||
  process.env.ATPROTO_PDS_WRITE_TEST_DISPOSABLE !== 'confirmed' ||
  process.env.ATPROTO_PDS_OAUTH_TEST_DISPOSABLE !== 'confirmed' ||
  repo !== 'redis://127.0.0.1:6398'
) {
  throw Error('Provider OAuth proof is restricted to disposable Redis 8.2');
}
const origin = 'https://pds.paper.example.org';
const clientId = 'https://writer.paper.example.org/oauth-client';
const appUri = 'https://writer.paper.example.org/app';
const webId = 'https://paper.example.org/users/oauth-proof';
const did = 'did:plc:' + 'v'.repeat(24);
const collection = 'app.bsky.feed.post';
const allowedScope = 'atproto repo:' + collection + '?action=create&action=update&action=delete';
const path = '/xrpc/com.atproto.repo.createRecord';
const htu = origin + path;
const grantUri = webId + '/data/grants/writer';
const error = (promise: Promise<unknown>, code: string) =>
  assert.rejects(promise, (e: CodedError) => e?.type === code || e?.code === code);
const sha = (token: string) => crypto.createHash('sha256').update(token, 'ascii').digest('base64url');
async function main() {
  const redis = new Redis(repo, {
    connectTimeout: 2500,
    maxRetriesPerRequest: 1,
    retryStrategy: () => null,
    lazyConnect: true
  });
  try {
    await redis.connect();
    assert.equal(await redis.ping(), 'PONG');
    // Valkey reports redis_version:7.2.4 for compatibility; its real version is valkey_version.
    const serverInfo = String(await redis.info('server'));
    assert(
      /(?:valkey_version:9\.|redis_version:8\.2\.)/u.test(serverInfo),
      'Require real Valkey 9.x or Redis 8.2 GETDEL/SET NX semantics'
    );
    const version = serverInfo.match(/valkey_version:([^\r\n]+)/u)?.[1]
      ? 'valkey ' + serverInfo.match(/valkey_version:([^\r\n]+)/u)![1]
      : 'redis ' + (serverInfo.match(/redis_version:([^\r\n]+)/u)?.[1] || '');
    const namespace = 'paper:pds:oauth:proof:' + crypto.randomBytes(10).toString('hex');
    const dpopState: DpopState = {
      redis,
      settings: {
        noncePrefix: namespace + ':nonce',
        replayPrefix: namespace + ':jti',
        nonceTtlSec: 120,
        replayTtlSec: 300
      }
    };
    dpopState.consumeNonce = (params: { audience: string; nonce: string }) =>
      oauthDpop.methods.consumeNonce.call(dpopState, params);
    const oauthState = {
      redis,
      settings: {
        keyPrefix: namespace + ':consent',
        ttlSec: 1800
      }
    };
    const { privateKey: issuerKey, publicKey: issuerPub } = await generateKeyPair('ES256');
    const { privateKey: dpopKey, publicKey: dpopPub } = await generateKeyPair('ES256');
    const { privateKey: otherDpopKey, publicKey: otherDpopPub } = await generateKeyPair('ES256');
    const dpopJwk = await exportJWK(dpopPub);
    const otherJwk = await exportJWK(otherDpopPub);
    const { calculateJwkThumbprint } = require('jose');
    const jkt = await calculateJwkThumbprint(dpopJwk, 'sha256');
    const issuerJwk = await exportJWK(issuerKey);
    const pubJwk = await exportJWK(issuerPub);
    issuerJwk.alg = 'ES256';
    pubJwk.alg = 'ES256';
    const issuer = 'https://paper.example.org';
    const tokenState = { settings: { issuer, audience: origin, accessTtlSec: 3600 } };
    let activeGrantId: string | undefined;
    const jwkCtx = {
      call: async (name: string, args: Record<string, unknown>) => {
        if (name === 'jwk.get') return { privateJwk: issuerJwk, publicJwk: pubJwk };
        // The account's sign-in fence (utils/oauth-sign-in-fence.mts): this proof raises none.
        if (name === 'triplestore.query') return [];
        if (name === 'oauth-consent.get') {
          return oauthConsent.actions.get.handler.call(oauthState, { params: args });
        }
        assert.fail('Unexpected JWT authority ' + name);
      }
    };
    const issue = async (
      scope = allowedScope,
      client = clientId,
      keyThumbprint = jkt,
      audienceOverride = origin,
      issuerOverride = issuer
    ) => {
      const session = {
        sub: did,
        canonicalAccountId: webId,
        clientId: client,
        scope,
        consentGrantId: activeGrantId,
        dpopJkt: keyThumbprint
      };
      if (scope === allowedScope && client === clientId && issuerOverride === issuer && audienceOverride === origin) {
        return oauthToken.methods.issueAccessToken.call(
          {
            settings: { issuer: issuerOverride, audience: audienceOverride, accessTtlSec: 3600 }
          },
          session,
          jwkCtx
        );
      }
      // Negative JWT fixtures are signed but can no longer be minted by the
      // production issuer because their scope/client/issuer is unauthorized.
      return new SignJWT({
        scope,
        client_id: client,
        canonical_account_id: webId,
        consent_grant_id: activeGrantId,
        cnf: { jkt: keyThumbprint }
      })
        .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt' })
        .setIssuer(issuerOverride)
        .setAudience(audienceOverride)
        .setSubject(did)
        .setIssuedAt()
        .setExpirationTime('15m')
        .sign(issuerKey);
    };
    const introspect = (token: string) =>
      oauthToken.actions.introspectAccessToken.handler.call(tokenState, { params: { token }, call: jwkCtx.call });
    const nonce = async () =>
      (
        await oauthDpop.actions.mintNonce.handler.call(dpopState, {
          params: { audience: origin }
        })
      ).nonce;
    const sign = async ({
      token,
      proofNonce,
      proofKey = dpopKey,
      jwk = dpopJwk,
      endpoint = htu,
      verb = 'POST',
      accessHash = sha(token),
      id = crypto.randomUUID()
    }: SignOptions) =>
      new SignJWT({
        htm: verb,
        htu: endpoint,
        iat: Math.floor(Date.now() / 1000),
        jti: id,
        nonce: proofNonce,
        ath: accessHash
      })
        .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk })
        .sign(proofKey);
    let pg = {
      owner: webId,
      app: appUri,
      did,
      state: 'active',
      grantUri,
      revision: '1'
    };
    const readCanonicalGrant = async ({ owner, app }: { owner: string; app: string }) =>
      owner === pg.owner && app === pg.app ? { ...pg } : null;
    const initialGrant = await oauthConsent.actions.upsert.handler.call(oauthState, {
      params: { canonicalAccountId: webId, clientId, scope: allowedScope }
    });
    activeGrantId = initialGrant.grantId;
    let introspections = 0,
      proofVerifications = 0,
      grantReads = 0;
    const call = async (name: string, args: { token: string; [key: string]: unknown }) => {
      if (name === 'oauth-token.introspectAccessToken') {
        introspections++;
        return introspect(args.token);
      }
      if (name === 'oauth-dpop-nonce.verifyProof') {
        proofVerifications++;
        return oauthDpop.actions.verifyProof.handler.call(dpopState, { params: args });
      }
      if (name === 'oauth-consent.get') {
        grantReads++;
        return oauthConsent.actions.get.handler.call(oauthState, { params: args });
      }
      throw Error('Unexpected OAuth service call');
    };
    const { createProviderPdsWriteAuthorization } = await import(
      pathToFileURL(resolve(__dirname, '../candidates/atproto-signed-repo-proof/provider-pds-write-oauth.mjs')).href
    );
    const candidate = createProviderPdsWriteAuthorization({
      call,
      readCanonicalGrant,
      resourceOrigin: origin,
      approvedApps: [{ clientId, appUri }],
      fixtureOnly: true
    });
    const token = await issue();
    assert.equal((await introspect(token)).active, true);
    // Same trusted issuer key, same DID, audience and granted permissions:
    // only the JWT type differs. A Solid ID token or arbitrary issuer JWT
    // must not be confused with this provider's at+jwt access token.
    const confusedType = await new SignJWT({
      scope: allowedScope,
      client_id: clientId,
      canonical_account_id: webId,
      cnf: { jkt }
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'JWT' })
      .setIssuer(issuer)
      .setAudience(origin)
      .setSubject(did)
      .setIssuedAt()
      .setExpirationTime('15m')
      .sign(issuerKey);
    assert.equal(
      (await introspect(confusedType)).active,
      false,
      'validly signed non-access JWT must not authorize PDS writes'
    );
    const missingType = await new SignJWT({
      scope: allowedScope,
      client_id: clientId,
      canonical_account_id: webId,
      cnf: { jkt }
    })
      .setProtectedHeader({ alg: 'ES256' })
      .setIssuer(issuer)
      .setAudience(origin)
      .setSubject(did)
      .setIssuedAt()
      .setExpirationTime('15m')
      .sign(issuerKey);
    assert.equal((await introspect(missingType)).active, false, 'missing at+jwt type must fail closed');
    const params = (value: string, proof: string, action = 'create') => ({
      authorization: 'DPoP ' + value,
      dpopProof: proof,
      method: 'POST',
      endpoint: 'com.atproto.repo.' + (action === 'put' ? 'putRecord' : action + 'Record'),
      did,
      webId,
      collection,
      action,
      requiredPermission: 'atproto:record-write'
    });
    const signedProof = async (value = token, overrides: Partial<SignOptions> = {}) =>
      sign({
        token: value,
        proofNonce: await nonce(),
        ...overrides
      });
    const goodJti = crypto.randomUUID();
    const goodProof = await signedProof(token, { id: goodJti });
    const auth = await candidate.authorize(params(token, goodProof));
    assert.equal(auth.ownerDid, did);
    assert.equal(auth.ownerWebId, webId);
    assert.equal(auth.consentRevision, '1');
    assert.equal(auth.appUri, appUri);
    assert.equal(auth.grantUri, grantUri);
    assert.equal(auth.collection, collection);
    assert.equal(auth.action, 'create');
    assert.equal(typeof auth.recheck, 'function');
    const beforeRecheck = proofVerifications;
    assert.equal((await auth.recheck()).verified, true);
    assert.equal(
      proofVerifications,
      beforeRecheck,
      'post-commit authorization must not reuse already consumed DPoP proof'
    );
    await error(candidate.authorize(params(token, goodProof)), 'INVALID_DPOP_NONCE');
    // An attacker replaying the same jti with a new nonce is also rejected
    // by the separate shared Redis SET NX replay ledger.
    await error(candidate.authorize(params(token, await signedProof(token, { id: goodJti }))), 'DPOP_REPLAY_DETECTED');

    const wrongIssuer = await issue(allowedScope, clientId, jkt, origin, 'https://untrusted.example.org');
    await error(candidate.authorize(params(wrongIssuer, await signedProof(wrongIssuer))), 'PDS_OAUTH_NOT_AUTHORIZED');
    const wrongAudience = await issue(allowedScope, clientId, jkt, 'https://another-pds.example.org');
    await error(
      candidate.authorize(params(wrongAudience, await signedProof(wrongAudience))),
      'PDS_OAUTH_NOT_AUTHORIZED'
    );
    const wrongClient = await issue(allowedScope, 'https://unapproved.example.org/client');
    await error(candidate.authorize(params(wrongClient, await signedProof(wrongClient))), 'PDS_OAUTH_NOT_AUTHORIZED');
    const noNonce = await sign({ token, proofNonce: undefined });
    await error(candidate.authorize(params(token, noNonce)), 'INVALID_DPOP_NONCE');
    const swappedToken = await issue();
    await error(
      candidate.authorize(params(swappedToken, await signedProof(swappedToken, { accessHash: sha(token) }))),
      'INVALID_DPOP_ATH'
    );
    const noAth = await signedProof(token, { accessHash: 'A'.repeat(43) });
    await error(candidate.authorize(params(token, noAth)), 'INVALID_DPOP_ATH');
    const forged = await signedProof(token, { proofKey: otherDpopKey, jwk: otherJwk });
    await error(candidate.authorize(params(token, forged)), 'INVALID_DPOP_PROOF');
    const wrongTarget = await signedProof(token, { endpoint: origin + '/xrpc/evil' });
    await error(candidate.authorize(params(token, wrongTarget)), 'INVALID_DPOP_PROOF');
    const wrongMethod = await signedProof(token, { verb: 'GET' });
    await error(candidate.authorize(params(token, wrongMethod)), 'INVALID_DPOP_PROOF');

    const onlyAtproto = await issue('atproto');
    await error(candidate.authorize(params(onlyAtproto, await signedProof(onlyAtproto))), 'PDS_OAUTH_NOT_AUTHORIZED');
    const readOnly = await issue('atproto repo:' + collection + '?action=delete');
    await error(candidate.authorize(params(readOnly, await signedProof(readOnly))), 'PDS_OAUTH_NOT_AUTHORIZED');
    const otherCollection = await issue('atproto repo:app.bsky.feed.like');
    await error(
      candidate.authorize(params(otherCollection, await signedProof(otherCollection))),
      'PDS_OAUTH_NOT_AUTHORIZED'
    );

    const putProof = await signedProof(token, { endpoint: origin + '/xrpc/com.atproto.repo.putRecord' });
    assert.equal((await candidate.authorize(params(token, putProof, 'put'))).action, 'put');
    const deleteProof = await signedProof(token, { endpoint: origin + '/xrpc/com.atproto.repo.deleteRecord' });
    assert.equal((await candidate.authorize(params(token, deleteProof, 'delete'))).action, 'delete');
    // The HTTP edge itself must consume a single signed DPoP proof and
    // perform its post-commit authorization through the same request-local
    // closure without running verifyProof a second time.
    const { createAuthenticatedRecordWriteXrpc } = await import(
      pathToFileURL(resolve(__dirname, '../candidates/atproto-signed-repo-proof/pds-write-xrpc-candidate.mjs')).href
    );
    let head = 'bafyre' + 'a'.repeat(53),
      records = 0;
    const nextHead = 'bafyre' + 'b'.repeat(53);
    const recordCid = 'bafyre' + 'c'.repeat(53);
    let onProjected: (() => Promise<void>) | null = null;
    let nonceIssuerAvailable = true;
    const writer = {
      verify: async () => ({
        commitCid: head,
        rootCid: 'bafyre' + 'd'.repeat(53),
        rev: records ? '2222222222223' : '2222222222222',
        recordCid: records ? recordCid : null,
        generation: records + 1
      }),
      write: async (args: { expectedCommitCid: string; accountId: string; did: string }) => {
        assert.equal(args.expectedCommitCid, head);
        assert.equal(args.accountId, webId);
        assert.equal(args.did, did);
        records++;
        head = records === 1 ? nextHead : 'bafyre' + 'e'.repeat(53);
        return {
          verified: true,
          accountId: webId,
          did,
          commitCid: head,
          rootCid: 'bafyre' + 'd'.repeat(53),
          rev: records === 1 ? '2222222222223' : '2222222222224',
          recordCid,
          generation: records + 1
        };
      }
    };
    const edge = createAuthenticatedRecordWriteXrpc({
      pdsOrigin: origin,
      fixtureOnly: true,
      resolveHostedAccount: async () => ({
        webId,
        activityPubActorId: webId,
        did,
        pdsUrl: origin,
        handle: 'writer.paper.example.org',
        atprotoManaged: true,
        atprotoSource: 'local',
        status: 'active'
      }),
      authorizeOwner: candidate.authorize,
      mintDpopNonce: async ({ audience }: { audience: string }) => {
        if (!nonceIssuerAvailable) throw Error('disposable Redis issuer unavailable');
        return oauthDpop.actions.mintNonce.handler.call(dpopState, {
          params: { audience }
        });
      },
      resolveSigner: async () => ({ publicKeyPem: 'disposable-public-key', signer: async () => Buffer.alloc(64) }),
      createFencedWriter: async () => writer,
      finalizeProjection: async (args: { commitCid: string; rev: string }) => {
        if (onProjected) await onProjected();
        return { ready: true, accountId: webId, did, commitCid: args.commitCid, rev: args.rev };
      }
    });
    const server = http.createServer((req, res) => edge.handle(req, res));
    try {
      await new Promise<void>((done, fail) => {
        server.once('error', fail);
        server.listen(0, '127.0.0.1', done);
      });
      const route = 'http://127.0.0.1:' + (server.address() as import('node:net').AddressInfo).port + path;
      const body = () => ({
        repo: did,
        collection,
        rkey: '3jzm3xwpf2222',
        swapCommit: head,
        record: { $type: collection, text: 'authenticated', createdAt: '2026-11-14T00:00:00.000Z' }
      });
      const post = async (proof: string, tokenValue = token, method = 'createRecord') => {
        const endpointUrl = route.replace('createRecord', method);
        const response = await fetch(endpointUrl, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: 'DPoP ' + tokenValue,
            dpop: proof
          },
          body: JSON.stringify(body()),
          signal: AbortSignal.timeout(6000)
        });
        return {
          status: response.status,
          data: (await response.json()) as XrpcBody,
          nonce: response.headers.get('dpop-nonce'),
          challenge: response.headers.get('www-authenticate'),
          cacheControl: response.headers.get('cache-control')
        };
      };
      // Exercise RFC 9449 resource-server challenge, not a manually
      // pre-minted fixture proof: a legitimate client must be able to
      // discover the nonce audience from the actual PDS HTTP response.
      const proofsBefore = proofVerifications;
      const missingNonceProof = await sign({ token, proofNonce: undefined });
      const challenged = await post(missingNonceProof);
      assert.equal(challenged.status, 401);
      assert.equal(challenged.data.error, 'use_dpop_nonce');
      assert.equal(challenged.challenge, 'DPoP error="use_dpop_nonce"');
      assert.equal(challenged.cacheControl, 'no-store');
      assert(/^[A-Za-z0-9_-]{16,128}$/.test(challenged.nonce!));
      assert.equal(records, 0, 'missing resource nonce never reaches signer');
      const initialProof = await sign({ token, proofNonce: challenged.nonce });
      const accepted = await post(initialProof);
      assert.equal(accepted.status, 200, JSON.stringify(accepted.data));
      assert.equal(records, 1);
      assert.equal(
        proofVerifications,
        proofsBefore + 2,
        'one failed nonce challenge plus one signed HTTP request; no replay on recheck'
      );
      assert.equal(accepted.data.commit!.cid, nextHead);
      const replay = await post(initialProof);
      assert.equal(replay.status, 401);
      assert.equal(replay.data.error, 'use_dpop_nonce');
      assert.equal(replay.challenge, 'DPoP error="use_dpop_nonce"');
      assert(/^[A-Za-z0-9_-]{16,128}$/.test(replay.nonce!));
      assert.equal(records, 1);
      nonceIssuerAvailable = false;
      const failedIssuer = await post(await sign({ token, proofNonce: undefined }));
      assert.equal(failedIssuer.status, 503, 'issuer storage failure is not an un-verifiable nonce challenge');
      assert.equal(failedIssuer.nonce, null);
      assert.equal(records, 1);
      nonceIssuerAvailable = true;
      onProjected = async () => {
        pg = { ...pg, state: 'blocked', revision: '2' };
      };
      const duringRevocation = await post(
        await signedProof(token, { endpoint: origin + '/xrpc/com.atproto.repo.putRecord' }),
        token,
        'putRecord'
      );
      assert.equal(duringRevocation.status, 503, 'after durable signed write, revocation must withhold success');
      assert.equal(records, 2);
      assert.equal(duringRevocation.data.error, 'InternalError');
      pg = { ...pg, state: 'active', revision: '1' };
      onProjected = null;
    } finally {
      await new Promise<void>((ok, fail) => server.close(e => (e ? fail(e) : ok())));
    }

    // A revoked canonical PG consent invalidates the request-local closure,
    // regardless of a still cryptographically valid, unexpired token.
    pg = { ...pg, state: 'blocked', revision: '2' };
    await error(auth.recheck(), 'PDS_OAUTH_NOT_AUTHORIZED');
    pg = { ...pg, state: 'active', revision: '3' };
    const freshProof = await signedProof();
    assert.equal((await candidate.authorize(params(token, freshProof))).consentRevision, '3');
    await oauthConsent.actions.revoke.handler.call(oauthState, {
      params: { canonicalAccountId: webId, clientId }
    });
    await error(auth.recheck(), 'PDS_OAUTH_NOT_AUTHORIZED');
    await error(candidate.authorize(params(token, await signedProof())), 'PDS_OAUTH_NOT_AUTHORIZED');

    const renewed = await oauthConsent.actions.upsert.handler.call(oauthState, {
      params: { canonicalAccountId: webId, clientId, scope: allowedScope }
    });
    assert.notEqual(renewed.grantId, activeGrantId);
    activeGrantId = renewed.grantId;
    assert.equal((await introspect(token)).active, false, 'Old JWT cannot resurrect on a newly approved OAuth grant');
    await error(candidate.authorize(params(token, await signedProof())), 'PDS_OAUTH_NOT_AUTHORIZED');
    const renewedToken = await issue();
    assert.equal((await introspect(renewedToken)).active, true);
    assert.equal(
      (await candidate.authorize(params(renewedToken, await signedProof(renewedToken)))).consentRevision,
      '3'
    );

    // Atomic across replicas: exactly one can consume the minted nonce.
    const sameNonce = await nonce();
    const concurrent = await Promise.allSettled([
      dpopState.consumeNonce!({ audience: origin, nonce: sameNonce }),
      dpopState.consumeNonce!({ audience: origin, nonce: sameNonce })
    ]);
    assert.equal(concurrent.filter(x => x.status === 'fulfilled').length, 1);
    assert.equal(concurrent.filter(x => x.status === 'rejected').length, 1);

    const originalEnv = process.env.NODE_ENV;
    try {
      process.env.NODE_ENV = 'production';
      await error(auth.recheck(), 'PDS_OAUTH_NOT_RELEASED');
      await error(candidate.authorize(params(token, await signedProof())), 'PDS_OAUTH_NOT_RELEASED');
    } finally {
      process.env.NODE_ENV = originalEnv;
    }
    assert.equal(proofVerifications >= 7, true);
    assert.equal(grantReads > 1, true);
    console.log(
      'PDS_OAUTH_DPOP_REDIS82_PROOF ' +
        JSON.stringify({
          signedAccessToken: true,
          realDpopSignature: true,
          athBound: true,
          issuerAndAudienceVerified: true,
          nonceAtomicGetdel: true,
          replayAtomicNx: true,
          granularRepoScopes: true,
          collectionActionChecked: true,
          clientBound: true,
          canonicalConsentRechecked: true,
          postCommitDpopNotReplayed: true,
          productionFuseClosed: true,
          resourceNonceChallenge: true,
          nonceIssuerUnavailableFailsClosed: true,
          version,
          proofVerifications,
          introspections,
          grantReads
        })
    );
  } finally {
    await redis.quit().catch(() => redis.disconnect());
  }
}
main().catch((e: CodedError) => {
  console.error('PDS auth proof failed:', e?.code || e?.name, String(e?.message || '').slice(0, 160));
  process.exitCode = 1;
});
