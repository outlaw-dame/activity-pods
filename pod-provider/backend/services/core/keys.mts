import crypto from 'crypto';
import { MIME_TYPES } from '@semapps/mime-types';
import { KEY_TYPES, KeysService } from '@semapps/crypto';
import { p256PublicPemToMultibase } from '../../lib/atproto-kem-key.mts';

const ATPROTO_KEY_TYPE = 'urn:secp256k1-key';
const VERIFICATION_METHOD_TYPE = 'https://w3id.org/security#VerificationMethod';
const SECP256K1_MULTICODEC_PREFIX = Buffer.from([0xe7, 0x01]);
/**
 * An account's ATProto KEM key (the DID document's #atproto_kem method): a P-256 key the reference PDS
 * (0.6.0 and later) publishes for permissioned spaces. It never signs anything here, and its private half never
 * leaves the key store: only its public did:key is answered.
 */
export const ATPROTO_KEM_KEY_TYPE = 'urn:p256-kem-key';

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** A key resource, as keys.container.get and ldp.resource.get answer it (JSON). */
type KeyResource = Record<string, unknown> & {
  '@type'?: unknown;
  type?: unknown;
  privateKeyPem?: string;
  publicKeyPem?: string;
  'rdfs:seeAlso'?: string;
};
/** The parts of a Moleculer Context the actions use. */
interface KeysContext {
  params: {
    keyType?: string;
    webId?: string;
    attachToWebId?: boolean;
    publishKey?: boolean;
    keyRef?: string;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
type LocalAction = <T = unknown>(params: Record<string, unknown>, opts: { parentCtx: KeysContext }) => Promise<T>;
/** The parts of the service the actions and the methods use. */
interface KeysServiceThis {
  actions: {
    generateSecp256k1KeyMaterial: LocalAction;
    generateP256KemKeyMaterial: LocalAction;
    generateEd25519Key: LocalAction;
    generateRsaKey: LocalAction;
    createKeyForActor: LocalAction;
  };
  secp256k1PublicPemToMultibase: (publicKeyPem: string) => string;
  _secp256k1CompressSpkiPublicKey: (publicKeyPem: string) => Buffer;
  _toBase58: (buffer: Buffer) => string;
}

function asArray(value: unknown): unknown[] {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}

export const ProviderKeysService = {
  mixins: [KeysService],
  settings: {
    podProvider: true
  },
  actions: {
    generateKey: {
      params: {
        keyType: { type: 'string' }
      },
      async handler(this: KeysServiceThis, ctx: KeysContext) {
        const { keyType } = ctx.params;

        if (keyType === ATPROTO_KEY_TYPE) {
          return this.actions.generateSecp256k1KeyMaterial({}, { parentCtx: ctx });
        }

        if (keyType === ATPROTO_KEM_KEY_TYPE) {
          return this.actions.generateP256KemKeyMaterial({}, { parentCtx: ctx });
        }

        if (keyType === KEY_TYPES.ED25519) {
          return this.actions.generateEd25519Key({}, { parentCtx: ctx });
        }

        if (keyType === KEY_TYPES.RSA) {
          return this.actions.generateRsaKey({}, { parentCtx: ctx });
        }

        throw new Error('Key type not supported.');
      }
    },

    generateSecp256k1KeyMaterial: {
      params: {},
      async handler() {
        return new Promise<KeyResource>((resolve, reject) => {
          crypto.generateKeyPair(
            'ec',
            {
              namedCurve: 'secp256k1',
              publicKeyEncoding: { type: 'spki', format: 'pem' },
              privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
            },
            (err, publicKeyPem, privateKeyPem) => {
              if (err) return reject(err);
              resolve({
                '@type': [ATPROTO_KEY_TYPE, VERIFICATION_METHOD_TYPE],
                publicKeyPem,
                privateKeyPem
              });
            }
          );
        });
      }
    },

    generateP256KemKeyMaterial: {
      params: {},
      async handler() {
        return new Promise<KeyResource>((resolve, reject) => {
          crypto.generateKeyPair(
            'ec',
            {
              namedCurve: 'prime256v1',
              publicKeyEncoding: { type: 'spki', format: 'pem' },
              privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
            },
            (err, publicKeyPem, privateKeyPem) => {
              if (err) return reject(err);
              resolve({
                '@type': [ATPROTO_KEM_KEY_TYPE, VERIFICATION_METHOD_TYPE],
                publicKeyPem,
                privateKeyPem
              });
            }
          );
        });
      }
    },

    /** Make an account's KEM key. Kept private: never attached to the WebID nor published as an LDP resource. */
    generateAtprotoKemKey: {
      params: {
        webId: { type: 'string' }
      },
      async handler(this: KeysServiceThis, ctx: KeysContext) {
        const keyObject = await this.actions.createKeyForActor<KeyResource & { id: string }>(
          { webId: ctx.params.webId, keyType: ATPROTO_KEM_KEY_TYPE, attachToWebId: false, publishKey: false },
          { parentCtx: ctx }
        );
        return {
          keyRef: keyObject.id,
          publicKeyMultibase: p256PublicPemToMultibase(keyObject.publicKeyPem as string)
        };
      }
    },

    /** The public did:key multibase of a KEM key. Never answers the private key. */
    getAtprotoKemPublicKey: {
      params: {
        keyRef: { type: 'string' }
      },
      async handler(this: KeysServiceThis, ctx: KeysContext) {
        const { keyRef } = ctx.params;
        const keyObject = await ctx.call<KeyResource>('keys.container.get', {
          resourceUri: keyRef,
          accept: MIME_TYPES.JSON,
          webId: 'system'
        });
        const keyTypes = asArray(keyObject['@type'] || keyObject.type);
        if (!keyTypes.includes(ATPROTO_KEM_KEY_TYPE)) {
          throw new Error('KEY_INVALID: keyRef must be a P-256 KEM key resource URI');
        }
        if (!keyObject.publicKeyPem) {
          throw new Error('KEY_UNAVAILABLE: publicKeyPem missing on KEM key resource');
        }
        return { keyRef, publicKeyMultibase: p256PublicPemToMultibase(keyObject.publicKeyPem) };
      }
    },

    /**
     * A KEM key with its private half, for the signing service alone (it derives the per-request MAC secret of a space
     * read from it). Never answered to any other caller; keys.container.get is a system read.
     */
    getAtprotoKemKeyPair: {
      params: {
        keyRef: { type: 'string' }
      },
      async handler(this: KeysServiceThis, ctx: KeysContext) {
        // Only the signing service may hold the private half, even inside the broker.
        if ((ctx as { caller?: string | null }).caller !== 'signing') {
          throw new Error('KEY_FORBIDDEN: only the signing service may load a KEM private key');
        }
        const { keyRef } = ctx.params;
        const keyObject = await ctx.call<KeyResource>('keys.container.get', {
          resourceUri: keyRef,
          accept: MIME_TYPES.JSON,
          webId: 'system'
        });
        const keyTypes = asArray(keyObject['@type'] || keyObject.type);
        if (!keyTypes.includes(ATPROTO_KEM_KEY_TYPE)) {
          throw new Error('KEY_INVALID: keyRef must be a P-256 KEM key resource URI');
        }
        if (!keyObject.privateKeyPem || !keyObject.publicKeyPem) {
          throw new Error('KEY_UNAVAILABLE: KEM key material missing on key resource');
        }
        return {
          keyRef,
          privateKeyPem: keyObject.privateKeyPem,
          publicKeyMultibase: p256PublicPemToMultibase(keyObject.publicKeyPem)
        };
      }
    },

    generateSecp256k1Key: {
      params: {
        webId: { type: 'string' },
        attachToWebId: { type: 'boolean', optional: true, default: false },
        publishKey: { type: 'boolean', optional: true, default: false }
      },
      async handler(this: KeysServiceThis, ctx: KeysContext) {
        const { webId, attachToWebId = false, publishKey = false } = ctx.params;

        const keyObject = await this.actions.createKeyForActor<KeyResource & { id: string }>(
          {
            webId,
            keyType: ATPROTO_KEY_TYPE,
            attachToWebId,
            publishKey
          },
          { parentCtx: ctx }
        );

        return {
          keyRef: keyObject.id,
          publicKeyRef: keyObject['rdfs:seeAlso'] || null,
          privateKeyPem: keyObject.privateKeyPem,
          publicKeyPem: keyObject.publicKeyPem,
          publicKeyMultibase: this.secp256k1PublicPemToMultibase(keyObject.publicKeyPem as string)
        };
      }
    },

    getAtprotoKeyPair: {
      params: {
        keyRef: { type: 'string' }
      },
      async handler(this: KeysServiceThis, ctx: KeysContext) {
        const { keyRef } = ctx.params;
        const keyObject = await ctx.call<KeyResource>('keys.container.get', {
          resourceUri: keyRef,
          accept: MIME_TYPES.JSON,
          webId: 'system'
        });

        const keyTypes = asArray(keyObject['@type'] || keyObject.type);
        if (!keyTypes.includes(ATPROTO_KEY_TYPE)) {
          throw new Error('KEY_INVALID: keyRef must be a private secp256k1 key resource URI');
        }
        if (!keyObject.privateKeyPem) {
          throw new Error('KEY_UNAVAILABLE: privateKeyPem missing on key resource');
        }

        let publicKeyPem = keyObject.publicKeyPem;
        if (!publicKeyPem && keyObject['rdfs:seeAlso']) {
          const publicKeyObject = await ctx.call<KeyResource>('ldp.resource.get', {
            resourceUri: keyObject['rdfs:seeAlso'],
            accept: MIME_TYPES.JSON,
            webId: 'system'
          });
          publicKeyPem = publicKeyObject.publicKeyPem;
        }
        if (!publicKeyPem) {
          throw new Error('KEY_UNAVAILABLE: publicKeyPem missing on key resource');
        }

        const publicKeyMultibase = this.secp256k1PublicPemToMultibase(publicKeyPem);

        return {
          keyRef,
          privateKeyPem: keyObject.privateKeyPem,
          publicKeyPem,
          publicKeyMultibase,
          // Temporary aliases for compatibility with existing callers.
          privateKey: keyObject.privateKeyPem,
          publicKey: publicKeyPem
        };
      }
    }
  },
  methods: {
    secp256k1PublicPemToMultibase(this: KeysServiceThis, publicKeyPem: string) {
      const compressedPoint = this._secp256k1CompressSpkiPublicKey(publicKeyPem);
      return `z${this._toBase58(Buffer.concat([SECP256K1_MULTICODEC_PREFIX, compressedPoint]))}`;
    },

    _secp256k1CompressSpkiPublicKey(publicKeyPem: string) {
      const publicKey = crypto.createPublicKey(publicKeyPem);
      const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
      const point = spkiDer.slice(-65);

      if (point.length !== 65 || point[0] !== 0x04) {
        throw new Error('Invalid secp256k1 SPKI key encoding');
      }

      const x = point.slice(1, 33);
      const y = point.slice(33, 65);
      // The point is 65 bytes long, so y has its 32 bytes.
      const prefix = (y[31]! & 1) === 0 ? 0x02 : 0x03;
      return Buffer.concat([Buffer.from([prefix]), x]);
    },

    _toBase58(buffer: Buffer) {
      if (buffer.length === 0) return '';

      let value = BigInt(`0x${buffer.toString('hex')}`);
      let out = '';
      while (value > 0n) {
        out = BASE58_ALPHABET[Number(value % 58n)] + out;
        value /= 58n;
      }

      for (let i = 0; i < buffer.length && buffer[i] === 0; i += 1) {
        out = '1' + out;
      }

      return out;
    }
  }
};

// Moleculer's service loader reads the default export.
export default ProviderKeysService;
