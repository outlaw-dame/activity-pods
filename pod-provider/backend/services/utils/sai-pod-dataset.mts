import { getDatasetFromUri } from '@semapps/ldp';

/**
 * The call options to read a Pod owner's SAI records in that owner's own Pod.
 *
 * SemApps reads a container in ctx.meta.dataset, which is the Pod of whoever is calling. When someone from another
 * Pod reads a collection here, that is the wrong Pod, and the read fails with "Container not found" instead of
 * answering whether the reader is one of the owner's apps.
 *
 * Give these to this.actions only: that starts a context of its own, so the caller keeps its Pod. ctx.call would
 * merge the dataset back into the caller's meta.
 */
export const inPodOf = <C,>(podOwner: unknown, ctx: C): { parentCtx: C; meta: { dataset: string } } => ({
  parentCtx: ctx,
  meta: { dataset: getDatasetFromUri(podOwner) as string }
});
