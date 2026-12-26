import { useMemo } from 'react';
import { useGetList } from 'react-admin';
import type { RaRecord } from 'react-admin';

/** The ids of the apps in the trusted-app directory: each one is the app's description URI, its client_id. */
const useTrustedApps = (): string[] => {
  const { data } = useGetList<RaRecord>('TrustedApp', {
    pagination: { page: 1, perPage: 1000 }
  });
  return useMemo(() => (data ?? []).map(app => String(app.id)), [data]);
};

export default useTrustedApps;
