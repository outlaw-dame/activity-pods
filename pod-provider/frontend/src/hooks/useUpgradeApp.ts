import { useCallback } from 'react';
import urlJoin from 'url-join';
import { useDataProvider } from 'react-admin';
import type { SemanticDataProvider } from '@semapps/semantic-data-provider';

const useUpgradeApp = () => {
  const dataProvider = useDataProvider<SemanticDataProvider>();

  const upgradeApp = useCallback(
    async ({ appUri, grantedAccessNeeds }: { appUri: string; grantedAccessNeeds: string[] }) => {
      await dataProvider.fetch(urlJoin(CONFIG.BACKEND_URL, '.auth-agent', 'upgrade-app'), {
        method: 'POST',
        headers: new Headers({
          'Content-Type': 'application/json'
        }),
        body: JSON.stringify({
          appUri,
          acceptedAccessNeeds: grantedAccessNeeds.filter((a: string) => !a.startsWith('apods:')),
          acceptedSpecialRights: grantedAccessNeeds.filter((a: string) => a.startsWith('apods:'))
        })
      });
    },
    [dataProvider]
  );

  return upgradeApp;
};

export default useUpgradeApp;
