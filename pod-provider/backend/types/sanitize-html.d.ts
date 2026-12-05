// sanitize-html ships without type declarations, and @types/sanitize-html is not a
// backend dependency. The parts the backend's TypeScript uses are declared here.
declare module 'sanitize-html' {
  interface SanitizeHtmlOptions {
    allowedTags?: string[] | false;
    allowedAttributes?: Record<string, string[]> | false;
  }

  function sanitizeHtml(dirty: string, options?: SanitizeHtmlOptions): string;

  export = sanitizeHtml;
}
