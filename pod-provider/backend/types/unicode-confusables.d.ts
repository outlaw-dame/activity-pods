// unicode-confusables 0.1 ships its declarations as index.ts.d, a name TypeScript
// does not look for, so the package reads as untyped. The parts the backend's
// TypeScript uses are declared here, as the package's own file declares them.
// Nothing checks these against the package, so update them when the package changes.
declare module 'unicode-confusables' {
  export function isConfusing(input: string): boolean;
  export function rectifyConfusion(input: string): string;
}
