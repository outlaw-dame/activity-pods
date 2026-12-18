import { isValidPodDatasetName } from './pod-dataset-name.mts';

/**
 * The Pod (dataset) a URI lives in on this provider, or null for a URI that is not on this provider.
 * Pod URIs are `${baseUrl}/${dataset}/...` (the actor is `${baseUrl}/${dataset}`), the layout SemApps'
 * getDatasetFromUri reads.
 */
export function podDatasetOf(uri: unknown, baseUrl: unknown): string | null {
  if (typeof uri !== 'string' || typeof baseUrl !== 'string' || !baseUrl) return null;
  let target: URL;
  let base: URL;
  try {
    target = new URL(uri);
    base = new URL(baseUrl);
  } catch {
    return null;
  }
  if (target.origin !== base.origin) return null;
  const basePath = base.pathname.endsWith('/') ? base.pathname : `${base.pathname}/`;
  if (!target.pathname.startsWith(basePath)) return null;
  const [segment] = target.pathname.slice(basePath.length).split('/');
  if (!segment) return null;
  let dataset: string;
  try {
    dataset = decodeURIComponent(segment);
  } catch {
    return null;
  }
  return isValidPodDatasetName(dataset) ? dataset : null;
}

/** True when the URI is exactly a Pod's actor URI, `${baseUrl}/${dataset}` with no query or fragment. */
export function isPodActorUri(uri: unknown, baseUrl: unknown): boolean {
  const dataset = podDatasetOf(uri, baseUrl);
  if (!dataset || typeof uri !== 'string') return false;
  const target = new URL(uri);
  if (target.search || target.hash) return false;
  const base = new URL(baseUrl as string);
  const basePath = base.pathname.endsWith('/') ? base.pathname : `${base.pathname}/`;
  return target.pathname === `${basePath}${encodeURIComponent(dataset)}` || target.pathname === `${basePath}${dataset}`;
}
