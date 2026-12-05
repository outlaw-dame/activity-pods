// sanitize-html ships without type declarations, and @types/sanitize-html is not a
// backend dependency. The parts the backend's TypeScript uses are declared here.
// Nothing checks these against the package, so update them when the package changes.
declare module 'sanitize-html' {
  interface SanitizeHtmlOptions {
    allowedTags?: string[] | false;
    allowedAttributes?: Record<string, string[]> | false;
    allowedSchemes?: string[];
    disallowedTagsMode?: 'discard' | 'escape' | 'recursiveEscape' | 'completelyDiscard';
  }

  function sanitizeHtml(dirty: string, options?: SanitizeHtmlOptions): string;

  export = sanitizeHtml;
}
