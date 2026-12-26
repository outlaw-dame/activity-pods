import { useEffect, useState } from 'react';
import { useDataProvider } from 'react-admin';
import type { SemanticDataProvider } from '@semapps/semantic-data-provider';

// Fetch a single resource for which we don't know the type
const useResource = (resourceUri: string | undefined, options: { enabled: boolean } = { enabled: true }) => {
  const dataProvider = useDataProvider<SemanticDataProvider>();
  // The fetched JSON-LD document (an empty array until it is loaded).
  const [resource, setResource] = useState<Record<string, any>>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isLoaded, setIsLoaded] = useState(false);

  useEffect(() => {
    (async () => {
      if (resourceUri && options.enabled) {
        try {
          const { json } = await dataProvider.fetch(resourceUri);
          setResource(json);
          setIsLoading(false);
          setIsLoaded(true);
        } catch (e) {
          console.error(e);
          setIsLoading(false);
        }
      }
    })();
  }, [resourceUri, options.enabled, dataProvider, setResource, setIsLoading, setIsLoaded]);

  return { data: resource, isLoading, isLoaded };
};

export default useResource;
