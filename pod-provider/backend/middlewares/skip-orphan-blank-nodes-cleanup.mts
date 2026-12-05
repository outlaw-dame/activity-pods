const TARGET_ACTION = 'triplestore.deleteOrphanBlankNodes';
const WARNING_INTERVAL_MS = 60 * 60 * 1000;

/** The parts of a Moleculer Context the middleware reads. */
interface CleanupContext {
  broker: { logger: { warn(message: string): void } };
}
type ActionHandler = (ctx: CleanupContext) => unknown;

/**
 * Optional operational workaround for upstream SemApps/triplestore blank-node cleanup issues.
 *
 * This intentionally does not mirror upstream's unconditional no-op middleware. Cleanup is skipped
 * only when explicitly enabled by configuration, because disabling orphan blank-node cleanup can
 * increase triplestore bloat and should be treated as a temporary mitigation.
 */
export const SkipOrphanBlankNodesCleanupMiddleware = ({ enabled = false }: { enabled?: unknown } = {}) => {
  let lastWarningAt = 0;

  return {
    name: 'SkipOrphanBlankNodesCleanupMiddleware',
    localAction(next: ActionHandler, action: { name: string }) {
      if (!enabled || action.name !== TARGET_ACTION) {
        return next;
      }

      return async (ctx: CleanupContext) => {
        const now = Date.now();
        if (now - lastWarningAt > WARNING_INTERVAL_MS) {
          lastWarningAt = now;
          ctx.broker.logger.warn(
            `${TARGET_ACTION} was skipped because SEMAPPS_SKIP_ORPHAN_BLANK_NODE_CLEANUP is enabled. ` +
              'This is a temporary workaround; monitor triplestore size and disable it once the underlying cleanup issue is resolved.'
          );
        }

        return {};
      };
    }
  };
};
