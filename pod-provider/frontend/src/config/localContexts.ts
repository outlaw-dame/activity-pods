import jsonld from 'jsonld';
import type { DocumentLoader, RemoteDocument } from 'jsonld';

/** A JSON-LD context document. Its context can be any JSON a server sends, so it is left open. */
export interface JsonLdContextDocument {
  '@context'?: unknown;
}
import activityStreamsContext from './context-as.json';

/*
 * JSON-LD contexts bundled with the app, so that signing in doesn't depend on
 * www.w3.org answering. Only the lookup is local: the data we send still names
 * the public address.
 *
 * context-as.json is a copy of pod-provider/backend/config/context-as.json
 * (Create React App can't import files from outside src). A test checks that
 * the two are identical.
 */
const LOCAL_CONTEXTS: Record<string, JsonLdContextDocument | undefined> = {
  'https://www.w3.org/ns/activitystreams': activityStreamsContext
};

export const getLocalContext = (url: string): JsonLdContextDocument | undefined => LOCAL_CONTEXTS[url];

export const withLocalContexts =
  (fallbackLoader: DocumentLoader): DocumentLoader =>
  async (url: string, options?: unknown): Promise<RemoteDocument> => {
    const document = getLocalContext(url);
    if (document) return { contextUrl: null, documentUrl: url, document };
    return fallbackLoader(url, options);
  };

// SemApps' data provider imports this same jsonld module, so its calls are covered too.
jsonld.documentLoader = withLocalContexts(jsonld.documentLoader);
