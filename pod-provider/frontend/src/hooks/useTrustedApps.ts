import { useEffect, useState } from 'react';
import { useGetList } from 'react-admin';
import type { RaRecord, UseGetListHookValue } from 'react-admin';

const useTrustedApps = () => {
  const [trustedApps, setTrustedApps] = useState<string[]>([]);

  // react-admin 4's useGetList returns no isLoaded (a react-admin 3 name), so it is read here as an optional value.
  const { data, isLoaded } = useGetList('TrustedApp', {
    pagination: { page: 1, perPage: 1000 }
  }) as UseGetListHookValue<RaRecord> & {
    isLoaded?: boolean;
  };

  useEffect(() => {
    if (isLoaded) {
      setTrustedApps(Object.values(data!).map(app => app['apods:baseUrl']));
    }
  }, [isLoaded, data, setTrustedApps]);

  return trustedApps;
};

export default useTrustedApps;
