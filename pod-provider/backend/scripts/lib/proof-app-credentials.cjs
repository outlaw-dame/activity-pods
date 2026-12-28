'use strict';

// The e2e proof scripts sign an app in with a DPoP proof, so its ID token is bound to the app's key (cnf.jkt). The
// Pod then accepts that token only with a fresh DPoP proof from that key for each request
// (utils/solid-dpop-policy.mts), as a real app sends it. register() records such a token with its key pair; headers()
// gives the Authorization (and DPoP) headers for any credential: a registered bound token gets "DPoP <token>" and a
// proof for this method and URL, anything else stays "Bearer <token>" (an owner session, or a token the script means
// to send without a proof).
const crypto = require('crypto');
const { SignJWT } = require('jose');

const boundKeys = new Map();

function register(token, keyPair) {
  if (typeof token !== 'string' || !keyPair?.privateKey || !keyPair?.publicJwk) throw new Error('bound credential');
  boundKeys.set(token, keyPair);
}

async function headers(credential, method, url) {
  if (!credential) return {};
  const keyPair = boundKeys.get(credential);
  if (!keyPair) return { authorization: 'Bearer ' + credential };
  const target = new URL(url);
  const proof = await new SignJWT({
    htm: method.toUpperCase(),
    htu: target.origin + target.pathname,
    jti: crypto.randomUUID(),
    ath: crypto.createHash('sha256').update(credential).digest('base64url')
  })
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: keyPair.publicJwk })
    .setIssuedAt(Math.floor(Date.now() / 1000))
    .sign(keyPair.privateKey);
  return { authorization: 'DPoP ' + credential, DPoP: proof };
}

module.exports = { register, headers };
