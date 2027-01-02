/** Operator-side reference qualification, not a production admission service.
 * Uses the existing JOSE dependency and Google's published HTTPS keys.
 * Does not issue an acquisition grant or authenticate disk lineage.
 */
import { createRemoteJWKSet, jwtVerify } from 'jose';
import type { JWTVerifyGetKey } from 'jose';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const issuer = 'https://accounts.google.com';
const jwksUrl = 'https://www.googleapis.com/oauth2/v3/certs';
const hex = /^[a-f0-9]{64}$/u;
const id = /^[1-9][0-9]{0,20}$/u;
const name = /^[a-z][a-z0-9-]{0,62}$/u;
/** Trusted operator pins; verifySignedInstance checks each one before use. */
export interface InstancePins {
  project: string;
  projectNumber: string;
  zone: string;
  instance: string;
  instanceId: string;
  serviceAccountId: string;
  challenge: string;
  authorizationSha256: string;
  notBefore: number;
}
interface ComputeEngineClaims {
  project_id?: unknown;
  zone?: unknown;
  instance_name?: unknown;
  instance_id?: unknown;
  project_number?: unknown;
  instance_creation_timestamp: number;
}
function refuse(): never {
  throw Error('Signed instance identity refused');
}
export function instanceAudience(challenge: unknown, authorizationSha256: unknown) {
  if (
    typeof challenge !== 'string' ||
    !hex.test(challenge) ||
    typeof authorizationSha256 !== 'string' ||
    !hex.test(authorizationSha256)
  )
    refuse();
  return 'urn:paper:acquisition-vm:v1:' + challenge + ':' + authorizationSha256;
}
function exactNumeric(value: unknown): string {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) return String(value);
  if (typeof value === 'string' && id.test(value)) return value;
  refuse();
}
export async function verifySignedInstance({
  token,
  pins,
  now = Date.now(),
  keyResolver
}: { token?: unknown; pins?: InstancePins; now?: number; keyResolver?: JWTVerifyGetKey } = {}) {
  try {
    if (
      typeof token !== 'string' ||
      token.length > 16384 ||
      !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u.test(token) ||
      !Number.isSafeInteger(now) ||
      !pins ||
      !(['project', 'zone', 'instance'] as const).every(k => typeof pins[k] === 'string' && name.test(pins[k])) ||
      !(['projectNumber', 'instanceId', 'serviceAccountId'] as const).every(
        k => typeof pins[k] === 'string' && id.test(pins[k])
      ) ||
      !Number.isSafeInteger(pins.notBefore) ||
      pins.notBefore > Math.floor(now / 1000) ||
      Math.floor(now / 1000) - pins.notBefore > 120
    )
      refuse();
    const audience = instanceAudience(pins.challenge, pins.authorizationSha256);
    // Only the library API accepts an injected resolver for synthetic tests.
    // The executable always uses the fixed Google HTTPS endpoint.
    const keys: JWTVerifyGetKey =
      keyResolver ??
      createRemoteJWKSet(new URL(jwksUrl), { timeoutDuration: 5000, cooldownDuration: 30000, cacheMaxAge: 60000 });
    const { payload: p, protectedHeader: h } = await jwtVerify(token, keys, {
      algorithms: ['RS256'],
      issuer,
      audience,
      requiredClaims: ['iss', 'aud', 'sub', 'iat', 'exp'],
      currentDate: new Date(now),
      maxTokenAge: 120,
      clockTolerance: 0
    });
    if (
      typeof h.kid !== 'string' ||
      !/^[A-Za-z0-9_-]{1,128}$/u.test(h.kid) ||
      Object.keys(h).some(k => !['alg', 'kid', 'typ'].includes(k)) ||
      (h.typ !== undefined && h.typ !== 'JWT') ||
      p.aud !== audience ||
      p.sub !== pins.serviceAccountId ||
      p.azp !== pins.serviceAccountId ||
      p.email_verified !== true ||
      !Number.isSafeInteger(p.iat) ||
      !Number.isSafeInteger(p.exp) ||
      p.iat! < pins.notBefore ||
      p.iat! > Math.floor(now / 1000) ||
      p.exp! <= p.iat! ||
      p.exp! - p.iat! > 3600
    )
      refuse();
    const vm = (p.google as { compute_engine?: ComputeEngineClaims } | undefined)?.compute_engine;
    if (
      !vm ||
      vm.project_id !== pins.project ||
      vm.zone !== pins.zone ||
      vm.instance_name !== pins.instance ||
      typeof vm.instance_id !== 'string' ||
      vm.instance_id !== pins.instanceId ||
      exactNumeric(vm.project_number) !== pins.projectNumber ||
      !Number.isSafeInteger(vm.instance_creation_timestamp) ||
      vm.instance_creation_timestamp <= 0 ||
      vm.instance_creation_timestamp > p.iat!
    )
      refuse();
    return Object.freeze({
      outcome: 'provider_signed_instance_verified',
      tokenSha256: createHash('sha256').update(token, 'ascii').digest('hex'),
      authorizationSha256: pins.authorizationSha256,
      providerInstanceIdentityVerified: true,
      providerVolumeIdentityVerified: false,
      independentCustodyCertified: false,
      physicalCommitCertified: false,
      canonicalCompletionAuthorized: false
    });
  } catch {
    refuse();
  }
}
async function main() {
  // All CLI values are trusted operator pins. Never derive them from JWT.
  const args = process.argv.slice(2),
    keys = [
      'project',
      'projectNumber',
      'zone',
      'instance',
      'instanceId',
      'serviceAccountId',
      'challenge',
      'authorizationSha256',
      'notBefore'
    ];
  if (args.length !== keys.length) refuse();
  const pins: Record<string, string | number | undefined> = Object.fromEntries(keys.map((k, i) => [k, args[i]]));
  if (!/^[0-9]{1,12}$/u.test(pins.notBefore as string)) refuse();
  pins.notBefore = Number(pins.notBefore);
  let length = 0;
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    length += chunk.length;
    if (length > 16385) refuse();
    chunks.push(chunk);
  }
  const bytes = Buffer.concat(chunks),
    token = bytes.toString('ascii').replace(/\n$/u, '');
  if (!Buffer.from(token + (bytes.at(-1) === 10 ? '\n' : ''), 'ascii').equals(bytes)) refuse();
  // verifySignedInstance checks the type and format of every pin before use.
  const result = await verifySignedInstance({ token, pins: pins as unknown as InstancePins });
  process.stdout.write(JSON.stringify(result) + '\n');
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    await main();
  } catch {
    process.stderr.write('Signed instance identity refused\n');
    process.exitCode = 1;
  }
}
