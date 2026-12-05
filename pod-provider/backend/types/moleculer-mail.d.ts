// moleculer-mail ships without type declarations. The backend's TypeScript only
// uses its service schema as a mixin, so that is all that is declared here.
// Nothing checks this against the package, so update it when the package changes.
declare module 'moleculer-mail' {
  const MailService: Record<string, unknown>;

  export = MailService;
}
