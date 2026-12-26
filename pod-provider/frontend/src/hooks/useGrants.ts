import { useCallback, useEffect, useState } from 'react';
import { arrayOf } from '../utils';
import { useDataProvider } from 'react-admin';
import type { GetListParams } from 'react-admin';
import type { JsonLdDocument } from './useAccessNeeds';

/** A granted special right (such as 'apods:ReadInbox') or a fetched interop:DataGrant record. */
export type Grant = JsonLdDocument | string;

const useGrants = (appUri: string) => {
  const [grants, setGrants] = useState<Grant[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState(false);
  const dataProvider = useDataProvider();

  const fetchGrants = useCallback(async () => {
    setError(false);
    try {
      let g: Grant[] = [];
      const { data: accessGrants } = await dataProvider.getList('AccessGrant', {
        filter: { 'http://www.w3.org/ns/solid/interop#grantee': appUri },
        pagination: { page: 1, perPage: Infinity }
        // No sort: the semantic data provider does not need one.
      } as GetListParams);
      for (const accessGrant of accessGrants) {
        if (accessGrant['apods:hasSpecialRights']) {
          g = [...g, ...arrayOf(accessGrant['apods:hasSpecialRights'])];
        }
        if (accessGrant['interop:hasDataGrant']) {
          const { data: dataGrants } = await dataProvider.getMany('DataGrant', {
            ids: arrayOf(accessGrant['interop:hasDataGrant'])
          });
          g = [...g, ...dataGrants];
        }
      }
      setGrants(g);
      setLoaded(true);
    } catch (e) {
      // Not marked loaded: without the grants, the settings must not offer to change them.
      console.error('Could not load the grants of', appUri, e);
      setError(true);
    }
  }, [dataProvider, appUri]);

  useEffect(() => {
    fetchGrants();
  }, [fetchGrants]);

  return { grants, loaded, error, refetch: fetchGrants };
};

export default useGrants;
