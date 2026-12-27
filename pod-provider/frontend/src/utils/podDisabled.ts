/** What the server answers a correct sign-in to a Pod its provider has disabled (backend middlewares/pod-access.mts). */
const POD_DISABLED_ANSWER = 'This Pod has been disabled by its provider';

/** Whether an error, or an answer's JSON body, says that the Pod is disabled. */
export const saysPodDisabled = (answer: unknown): boolean =>
  typeof (answer as { message?: unknown } | null | undefined)?.message === 'string' &&
  (answer as { message: string }).message.includes(POD_DISABLED_ANSWER);

export class PodDisabledError extends Error {
  constructor() {
    super(POD_DISABLED_ANSWER);
    this.name = 'PodDisabledError';
  }
}
