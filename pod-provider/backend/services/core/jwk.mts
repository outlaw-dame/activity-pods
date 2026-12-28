import fs from 'fs';
import path from 'path';
import { generateKeyPair, exportJWK, importJWK, jwtVerify } from 'jose';
import type { JWK } from 'jose';
import { resolveJwtKeyDir } from '../../utils/jwt-key-dir.mts';

/** The parts of the service the lifecycle handler and the actions use. */
interface JwkServiceThis {
  settings: { jwtPath: string; alg: string };
  logger: { info: (message: string) => void };
  actions: { generateKeyPair: (params: { privateKeyPath: string; publicKeyPath: string }) => Promise<unknown> };
  privateJwk: JWK;
  publicJwk: JWK;
}

/**
 * Seconds past an ID token's expiry that it still counts, for clock drift between the Pod and an app's server. An app
 * that renews gets a one-hour ID token (config/oidc.js) and renews when it thinks the hour is up; without this a
 * request sent in its last second, or from a server whose clock runs a little slow, is refused and the app signed out.
 * The same as the provider's own clockTolerance.
 */
export const TOKEN_CLOCK_TOLERANCE_SECONDS = 120;

// See https://github.com/CommunitySolidServer/CommunitySolidServer/blob/15a929a87e4ce00c0ed266e296405c8e4a22d4a7/src/identity/configuration/CachedJwkGenerator.ts
export const JwkService = {
  name: 'jwk',
  settings: {
    jwtPath: resolveJwtKeyDir(process.env, path.resolve(import.meta.dirname, '../../jwt')),
    alg: 'ES256'
  },
  async created(this: JwkServiceThis) {
    const privateKeyPath = path.resolve(this.settings.jwtPath, 'jwk' + this.settings.alg + '.key');
    const publicKeyPath = path.resolve(this.settings.jwtPath, 'jwk' + this.settings.alg + '.key.pub');

    if (!fs.existsSync(privateKeyPath) && !fs.existsSync(publicKeyPath)) {
      this.logger.info('JWK not found, generating...');
      fs.mkdirSync(this.settings.jwtPath, { recursive: true, mode: 0o700 });
      await this.actions.generateKeyPair({ privateKeyPath, publicKeyPath });
    } else {
      // JSON.parse reads the Buffer as a string, as it always has.
      this.privateJwk = JSON.parse(fs.readFileSync(privateKeyPath) as unknown as string) as JWK;
      this.publicJwk = JSON.parse(fs.readFileSync(publicKeyPath) as unknown as string) as JWK;
    }
  },
  actions: {
    async generateKeyPair(this: JwkServiceThis, ctx: { params: { privateKeyPath: string; publicKeyPath: string } }) {
      const { privateKeyPath, publicKeyPath } = ctx.params;

      const { privateKey, publicKey } = await generateKeyPair(this.settings.alg);

      this.privateJwk = await exportJWK(privateKey);
      this.publicJwk = await exportJWK(publicKey);

      this.privateJwk.alg = this.settings.alg;
      this.publicJwk.alg = this.settings.alg;

      fs.writeFileSync(privateKeyPath, JSON.stringify(this.privateJwk), { mode: 0o600 });
      fs.writeFileSync(publicKeyPath, JSON.stringify(this.publicJwk));
    },
    async get(this: JwkServiceThis) {
      return { privateJwk: this.privateJwk, publicJwk: this.publicJwk };
    },
    async verifyToken(this: JwkServiceThis, ctx: { params: { token: string } }) {
      const { token } = ctx.params;

      const publicKey = await importJWK(this.publicJwk, this.settings.alg);

      try {
        const { payload } = await jwtVerify(token, publicKey, { clockTolerance: TOKEN_CLOCK_TOLERANCE_SECONDS });
        return payload;
      } catch {
        // Return nothing. It will trigger a 401 error.
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default JwkService;
