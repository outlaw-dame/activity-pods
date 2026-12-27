import { useState, useEffect } from 'react';
import urlJoin from 'url-join';
import { useDataProvider, useGetIdentity } from 'react-admin';
import type { RaRecord } from 'react-admin';
import type { SemanticDataProvider } from '@semapps/semantic-data-provider';

const useOwnedGroups = () => {
  const dataProvider = useDataProvider<SemanticDataProvider>();
  const { data: identity } = useGetIdentity();
  const [groups, setGroups] = useState<RaRecord[]>([]);

  useEffect(() => {
    if (identity?.id) {
      const podProviderUrl = new URL(String(identity.id)).origin;
      dataProvider
        .fetch(urlJoin(podProviderUrl, '.account/groups'))
        .then(({ json }) =>
          dataProvider.getMany('Actor', {
            ids: json
          })
        )
        .then(({ data }) => {
          setGroups(data);
        });
    }
  }, [dataProvider, identity, setGroups]);

  return groups;
};

export default useOwnedGroups;
