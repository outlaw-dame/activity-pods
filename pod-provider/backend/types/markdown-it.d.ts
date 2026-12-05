// markdown-it ships without type declarations, and @types/markdown-it is not a
// backend dependency. The parts the backend's TypeScript uses are declared here.
// Nothing checks these against the package, so update them when the package changes.
declare module 'markdown-it' {
  interface MarkdownItOptions {
    html?: boolean;
    linkify?: boolean;
    breaks?: boolean;
  }

  class MarkdownIt {
    constructor(options?: MarkdownItOptions);
    render(src: string, env?: unknown): string;
  }

  export default MarkdownIt;
}
