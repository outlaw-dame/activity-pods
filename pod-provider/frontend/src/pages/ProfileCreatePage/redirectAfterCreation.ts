import { resolveLoginReturn } from '../loginNavigationPolicy.mjs';

/** Where to go once the profile is created: an app page or an address of the backend, never another site. */
export const redirectAfterCreation = (
  value: string | null,
  options: { backendUrl: string; frontendOrigin: string }
): string => (value ? resolveLoginReturn(value, options).url : '/');
