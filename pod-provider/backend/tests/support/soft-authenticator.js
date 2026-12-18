/**
 * A software WebAuthn authenticator for tests: a P-256 key that answers registration (attestation "none") and
 * authentication requests the way a platform authenticator does, with user presence and user verification.
 */
const crypto = require('crypto');
const { isoCBOR } = require('@simplewebauthn/server/helpers');

const b64url = buffer => Buffer.from(buffer).toString('base64url');
const sha256 = data => crypto.createHash('sha256').update(data).digest();

function createSoftAuthenticator({ origin, rpId }) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const credentialId = crypto.randomBytes(16);
  let counter = 0;
  let userHandle = null;

  const clientData = (type, challenge) =>
    Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }), 'utf8');

  return {
    id: b64url(credentialId),

    register(options) {
      userHandle = options.user.id;
      const coseKey = new Map([
        [1, 2], // kty: EC2
        [3, -7], // alg: ES256
        [-1, 1], // crv: P-256
        [-2, Buffer.from(jwk.x, 'base64url')],
        [-3, Buffer.from(jwk.y, 'base64url')]
      ]);
      const idLength = Buffer.alloc(2);
      idLength.writeUInt16BE(credentialId.length);
      const authData = Buffer.concat([
        sha256(rpId),
        Buffer.from([0x45]), // user present, user verified, attested credential data
        Buffer.alloc(4), // counter 0
        Buffer.alloc(16), // AAGUID
        idLength,
        credentialId,
        Buffer.from(isoCBOR.encode(coseKey))
      ]);
      const attestationObject = isoCBOR.encode(new Map([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', authData]
      ]));
      return {
        id: b64url(credentialId),
        rawId: b64url(credentialId),
        type: 'public-key',
        response: {
          clientDataJSON: b64url(clientData('webauthn.create', options.challenge)),
          attestationObject: b64url(attestationObject),
          transports: ['internal']
        },
        clientExtensionResults: {}
      };
    },

    authenticate(options) {
      const counterBytes = Buffer.alloc(4);
      counterBytes.writeUInt32BE(counter);
      const authenticatorData = Buffer.concat([sha256(rpId), Buffer.from([0x05]), counterBytes]);
      const clientDataJSON = clientData('webauthn.get', options.challenge);
      const signature = crypto.sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey);
      return {
        id: b64url(credentialId),
        rawId: b64url(credentialId),
        type: 'public-key',
        response: {
          clientDataJSON: b64url(clientDataJSON),
          authenticatorData: b64url(authenticatorData),
          signature: b64url(signature),
          userHandle
        },
        clientExtensionResults: {}
      };
    }
  };
}

module.exports = { createSoftAuthenticator };
