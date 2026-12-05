// url-join 4 ships without type declarations, and @types/url-join is not a
// backend dependency. The parts the backend's TypeScript uses are declared here.
// Nothing checks these against the package, so update them when the package changes.
declare module 'url-join' {
  function urlJoin(...parts: string[]): string;

  export = urlJoin;
}
