export const disposableOrigin = 'https://paper-e2e.test:3443';
export const disposableApp = 'https://app-e2e.test:3443/app';

// No environment combination can activate this route at a normal production
// origin. The eventual production release requires a separately reviewed
// lifecycle/other-writer and distributed cache fence, not a flag flip.
export function nativeScopedEndpointEnabled(env = process.env): boolean {
  return env.NODE_ENV === 'test' &&
    env.APODS_ATPROTO_TEST_STORAGE_DISPOSABLE === 'confirmed' &&
    env.APODS_SAI_SCOPED_ENDPOINT_DISPOSABLE === 'confirmed' &&
    env.SEMAPPS_HOME_URL === disposableOrigin + '/';
}

