// Minimal declarations for the packages the app uses that ship no types of their own (TS7016).
// They cover only what the app calls.

declare module 'jsonld' {
  /** A JSON-LD node object; its properties depend on the data, so their values are left open. */
  export type JsonLdNode = Record<string, any>;

  export interface RemoteDocument {
    contextUrl: string | null;
    documentUrl: string;
    document: unknown;
  }

  export type DocumentLoader = (url: string, options?: unknown) => Promise<RemoteDocument>;

  export interface JsonLdOptions {
    documentLoader?: DocumentLoader;
    [option: string]: unknown;
  }

  const jsonld: {
    expand(input: unknown, options?: JsonLdOptions): Promise<JsonLdNode[]>;
    compact(input: unknown, context: unknown, options?: JsonLdOptions): Promise<JsonLdNode>;
    /** The loader every call uses unless its options name another one. */
    documentLoader: DocumentLoader;
  };
  export default jsonld;
}

declare module 'react-helmet' {
  import * as React from 'react';

  export interface HelmetProps {
    children?: React.ReactNode;
    title?: string;
    defaultTitle?: string;
    titleTemplate?: string;
    htmlAttributes?: Record<string, string>;
    bodyAttributes?: Record<string, string>;
  }

  export class Helmet extends React.Component<HelmetProps> {}
  export default Helmet;
}

declare module 'react-copy-to-clipboard' {
  import * as React from 'react';

  export interface CopyToClipboardProps {
    text: string;
    onCopy?: (text: string, result: boolean) => void;
    options?: { debug?: boolean; message?: string; format?: string };
    children: React.ReactElement;
  }

  export class CopyToClipboard extends React.Component<CopyToClipboardProps> {}
  export default CopyToClipboard;
}
