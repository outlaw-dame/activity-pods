import { useEffect, useState } from 'react';
import { fetchUtils } from 'react-admin';
import { fetchProviderApps, getProviderAppUris } from '../utils/providerApps';

/** The apps this provider offers itself, read from each app's own description. */
const useProviderApps = () => {
  const [providerApps, setProviderApps] = useState<Awaited<ReturnType<typeof fetchProviderApps>>>([]);

  useEffect(() => {
    let cancelled = false;
    // Not the data provider: these are public documents on the apps' own servers, read without the proxy.
    fetchProviderApps(getProviderAppUris(), (uri: string) => fetchUtils.fetchJson(uri)).then(apps => {
      if (!cancelled) setProviderApps(apps);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  return providerApps;
};

export default useProviderApps;
