import { useEffect, useState } from 'react';
import urlJoin from 'url-join';
import jsonld from 'jsonld';
import { useDataProvider, useGetIdentity } from 'react-admin';
import type { SemanticDataProvider } from '@semapps/semantic-data-provider';
import type { JsonLdDocument } from './useAccessNeeds';

const useResourcesByType = (containerUri: string | undefined, typeRegistration: JsonLdDocument | undefined) => {
  const { data: identity } = useGetIdentity();
  const dataProvider = useDataProvider<SemanticDataProvider>();
  // The raw SPARQL JSON results (an empty array until they are loaded).
  const [resources, setResources] = useState<unknown>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isLoaded, setIsLoaded] = useState(false);

  useEffect(() => {
    (async () => {
      if (containerUri && typeRegistration && identity?.id) {
        try {
          const [expandedTypeRegistration] = await jsonld.expand(typeRegistration);
          const expandedLabelPredicate =
            expandedTypeRegistration?.['http://activitypods.org/ns/core#labelPredicate']?.[0]?.['@id'];

          const { json } = await dataProvider.fetch(urlJoin(String(identity.id), 'sparql'), {
            method: 'POST',
            body: `
              PREFIX ldp: <http://www.w3.org/ns/ldp#>
              PREFIX dc: <http://purl.org/dc/terms/>
              SELECT ?resourceUri ?label ?creator ?created ?modified
              WHERE {
                <${containerUri}> ldp:contains ?resourceUri .
                OPTIONAL {
                  ${expandedLabelPredicate ? `?resourceUri <${expandedLabelPredicate}> ?label . ` : ''}
                  ?resourceUri dc:creator ?creator .
                  ?resourceUri dc:created ?created .
                  ?resourceUri dc:modified ?modified .
                }
              }
            `
          });

          setResources(json);
          setIsLoading(false);
          setIsLoaded(true);
        } catch (e) {
          console.error(e);
          setIsLoading(false);
        }
      }
    })();
  }, [containerUri, typeRegistration, identity, dataProvider, setResources, setIsLoading, setIsLoaded]);

  return { resources, isLoading, isLoaded };
};

export default useResourcesByType;
