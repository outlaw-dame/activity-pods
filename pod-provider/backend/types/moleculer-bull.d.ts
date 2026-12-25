// moleculer-bull 0.2 ships without type declarations. The backend's TypeScript only
// uses the function that makes its queue mixin, so that is all that is declared here.
// Nothing checks this against the package, so update it when the package changes.
declare module 'moleculer-bull' {
  function QueueService(url?: string, queueOpts?: Record<string, unknown>): Record<string, unknown>;

  export = QueueService;
}
