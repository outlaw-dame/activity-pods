import { useCallback } from 'react';
import urlJoin from 'url-join';
import { useDataProvider, useNotify } from 'react-admin';
import type { SemanticDataProvider } from '@semapps/semantic-data-provider';
import type { JsonLdDocument } from './useAccessNeeds';

const useRemoveApp = () => {
  const notify = useNotify();
  const dataProvider = useDataProvider<SemanticDataProvider>();

  const removeApp = useCallback(
    async ({ application }: { application: JsonLdDocument }) => {
      await dataProvider.fetch(urlJoin(CONFIG.BACKEND_URL, '.auth-agent', 'remove-app'), {
        method: 'POST',
        headers: new Headers({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ appUri: application.id })
      });

      const currentUrl = new URL(window.location.href);
      const logoutUrl = new URL(application['oidc:post_logout_redirect_uris']);
      logoutUrl.searchParams.append('redirect', urlJoin(currentUrl.origin, '/apps?removed=true'));
      window.location.href = logoutUrl.toString();
    },
    [dataProvider, notify]
  );

  return removeApp;
};

export default useRemoveApp;
