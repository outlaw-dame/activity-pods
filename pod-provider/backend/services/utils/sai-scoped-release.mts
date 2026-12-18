const primaryOrigin = 'https://paper-e2e.test:3443';
const secondaryOrigin = 'https://paper-e2e-secondary.test:3443';
export const disposableApp = 'https://app-e2e.test:3443/app';

function disposableTestMarkers(env: NodeJS.ProcessEnv): boolean {
  return env.NODE_ENV === 'test' &&
    env.APODS_ATPROTO_TEST_STORAGE_DISPOSABLE === 'confirmed' &&
    env.APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE === 'confirmed';
}

function selectedOrigin(env: NodeJS.ProcessEnv): string | null {
  if (!disposableTestMarkers(env)) return null;
  const second = env['APODS_SAI_SECOND_PROVIDER_DISPOSABLE'];
  if (second === 'confirmed' && env.SEMAPPS_HOME_URL === secondaryOrigin + '/') return secondaryOrigin;
  if ((second === undefined || second === '') && env.SEMAPPS_HOME_URL === primaryOrigin + '/') return primaryOrigin;
  return null;
}

// Fixed at provider startup, never supplied by an HTTP caller. The secondary
// identity is exclusively a separately provisioned disposable CI fixture.
export const disposableOrigin = selectedOrigin(process.env) ?? primaryOrigin;

// Production release still requires separately reviewed lifecycle/other-writer
// and distributed cache fencing. Neither fixture can activate normal origins.
export function nativeScopedEndpointEnabled(env = process.env): boolean {
  const origin = selectedOrigin(env);
  return origin !== null && (env !== process.env || origin === disposableOrigin);
}
