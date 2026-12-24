// Not utils.ts's arrayOf: that module reads CONFIG as it loads, so it can't be imported in a test.
const arrayOf = value => (Array.isArray(value) ? value : value === undefined || value === null ? [] : [value]);

/** The application URIs this provider offers on its Apps page (the backend's SEMAPPS_PROVIDER_APPS). */
export const getProviderAppUris = () =>
  typeof CONFIG !== 'undefined' && Array.isArray(CONFIG.PROVIDER_APPS) ? CONFIG.PROVIDER_APPS : [];

const isWebUrl = value => {
  try {
    return ['https:', 'http:'].includes(new URL(value).protocol);
  } catch (e) {
    return false;
  }
};

/** True for an app description that answers for the URI it was read from and has what the card shows. */
export const isAppDescription = (app, appUri) =>
  app?.id === appUri &&
  arrayOf(app.type).includes('interop:Application') &&
  Boolean(app['interop:applicationName']) &&
  isWebUrl(app['oidc:client_uri']);

/** Reads each app's description; an app that cannot be read, or describes something else, is left out. */
export const fetchProviderApps = async (appUris, fetchJson) => {
  const apps = await Promise.all(
    appUris.map(async appUri => {
      try {
        const { json } = await fetchJson(appUri);
        return isAppDescription(json, appUri) ? json : undefined;
      } catch (e) {
        return undefined;
      }
    })
  );
  return apps.filter(Boolean);
};

/** The provider's own apps first, then the public directory's, each app once. */
export const mergeApps = (providerApps, directoryApps) => {
  const ownUris = providerApps.map(app => app.id);
  return [...providerApps, ...arrayOf(directoryApps).filter(app => !ownUris.includes(app.id))];
};

/**
 * Where the "Open application" button leads. An app that supports OpenID Connect's third-party initiated login
 * (initiate_login_uri) is told which provider to sign in with, so it opens signed in; others open at their home page.
 */
export const getAppLaunchUrl = (app, issuer) => {
  const initiateLoginUri = app['oidc:initiate_login_uri'];
  if (issuer && isWebUrl(initiateLoginUri)) {
    const url = new URL(initiateLoginUri);
    url.searchParams.set('iss', issuer);
    return url.toString();
  }
  return app['oidc:client_uri'];
};
