import { resolveLoginReturn } from '../loginNavigationPolicy.mjs';

/** Where to go once the profile is created: an app page or an address of the backend, never another site. */
export const redirectAfterCreation = (value, options) => (value ? resolveLoginReturn(value, options).url : '/');
