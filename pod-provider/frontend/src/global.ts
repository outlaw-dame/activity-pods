export {};

// window.CONFIG, written by the backend at /.well-known/config.js (backend/services/frontend-config.mts).
interface GlobalConfig {
  INSTANCE_NAME: string;
  INSTANCE_DESCRIPTION: Record<string, string | null>;
  INSTANCE_OWNER: string | null;
  INSTANCE_AREA: string | null;
  AVAILABLE_LOCALES: string[];
  DEFAULT_LOCALE: string;
  ENABLE_GROUPS: boolean;
  BACKEND_URL: string;
  /** The address the app lives at (the backend's SEMAPPS_FRONTEND_URL), or null when unset. */
  APP_URL: string | null;
  /** The application URIs this provider offers on its Apps page (the backend's SEMAPPS_PROVIDER_APPS). */
  PROVIDER_APPS: string[];
  MAPBOX_ACCESS_TOKEN: string | null;
  COLOR_PRIMARY: string;
  COLOR_SECONDARY: string;
}

declare global {
  // A global object property must use var in a TypeScript ambient declaration.
  // eslint-disable-next-line no-var
  var CONFIG: GlobalConfig;
}
