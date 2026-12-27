/** An application's description (interop:Application), as read from its URI or the public directory. */
export interface AppDescription {
  id: string;
  type?: string | string[];
  'interop:applicationName'?: string;
  'oidc:client_uri'?: string;
  'oidc:initiate_login_uri'?: string;
  [property: string]: unknown;
}

// Not utils.ts's arrayOf: that module reads CONFIG as it loads, so it can't be imported in a test.
const arrayOf = <T>(value: T | T[] | null | undefined): T[] =>
  Array.isArray(value) ? value : value === undefined || value === null ? [] : [value];

/** The application URIs this provider offers on its Apps page (the backend's SEMAPPS_PROVIDER_APPS). */
export const getProviderAppUris = (): string[] =>
  typeof CONFIG !== 'undefined' && Array.isArray(CONFIG.PROVIDER_APPS) ? CONFIG.PROVIDER_APPS : [];

const isWebUrl = (value: unknown): value is string => {
  try {
    return ['https:', 'http:'].includes(new URL(value as string).protocol);
  } catch (e) {
    return false;
  }
};

/** True for an app description that answers for the URI it was read from and has what the card shows. */
export const isAppDescription = (
  app: Partial<AppDescription> | null | undefined,
  appUri: string
): app is AppDescription =>
  app?.id === appUri &&
  arrayOf(app.type).includes('interop:Application') &&
  Boolean(app['interop:applicationName']) &&
  isWebUrl(app['oidc:client_uri']);

/** The address of an app's logo, which its description gives as a link object or as plain text. */
export const getAppThumbnail = (app: Partial<AppDescription>): string | undefined => {
  const thumbnail = app['interop:applicationThumbnail'] as string | { id?: string } | null | undefined;
  return (typeof thumbnail === 'string' ? thumbnail : thumbnail?.id) || undefined;
};

/** Reads each app's description; an app that cannot be read, or describes something else, is left out. */
export const fetchProviderApps = async (
  appUris: string[],
  fetchJson: (url: string) => Promise<{ json: unknown }>
): Promise<AppDescription[]> => {
  const apps = await Promise.all(
    appUris.map(async appUri => {
      try {
        const { json } = await fetchJson(appUri);
        // A description is JSON from the app's own server: isAppDescription checks what is read from it.
        const description = json as Partial<AppDescription> | null | undefined;
        return isAppDescription(description, appUri) ? description : undefined;
      } catch (e) {
        return undefined;
      }
    })
  );
  return apps.filter((app): app is AppDescription => Boolean(app));
};

/** The provider's own apps first, then the public directory's, each app once. */
export const mergeApps = (
  providerApps: AppDescription[],
  directoryApps: AppDescription | AppDescription[] | null | undefined
): AppDescription[] => {
  const ownUris = providerApps.map(app => app.id);
  return [...providerApps, ...arrayOf(directoryApps).filter(app => !ownUris.includes(app.id))];
};

/**
 * Where the "Open application" button leads. An app that supports OpenID Connect's third-party initiated login
 * (initiate_login_uri) is told which provider to sign in with, so it opens signed in; others open at their home page.
 */
export const getAppLaunchUrl = (app: AppDescription, issuer: string | null | undefined): string | undefined => {
  const initiateLoginUri = app['oidc:initiate_login_uri'];
  if (issuer && isWebUrl(initiateLoginUri)) {
    const url = new URL(initiateLoginUri);
    url.searchParams.set('iss', issuer);
    return url.toString();
  }
  return app['oidc:client_uri'];
};
