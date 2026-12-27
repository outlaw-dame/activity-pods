import type { Container } from '@semapps/semantic-data-provider';

/**
 * A data server as SemApps reads it. Its own DataServersConfig type requires the containers, but the data provider
 * treats them as optional, and the Pod provider's server declares none: its containers come from the Pod.
 */
interface DataServerSettings {
  baseUrl: string;
  authServer?: boolean;
  noProxy?: boolean;
  containers?: Container[];
}

const dataServers: Record<string, DataServerSettings> = {
  podProvider: {
    authServer: true,
    baseUrl: CONFIG.BACKEND_URL
  },
  activitypods: {
    baseUrl: 'https://activitypods.org/data/',
    containers: [
      {
        server: 'activitypods',
        path: '/pod-providers',
        types: ['apods:PodProvider']
      },
      {
        server: 'activitypods',
        path: '/trusted-apps',
        types: ['interop:Application']
      }
    ],
    noProxy: true // HTTP signature is not supported on that server
  }
};

export default dataServers;
