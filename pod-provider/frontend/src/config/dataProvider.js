import urlJoin from 'url-join';
import { dataProvider } from '@semapps/semantic-data-provider';
import * as resources from '../resources';
import dataServers from './dataServers';
import loadUserStorage from './loadUserStorage';

export default dataProvider({
  dataServers,
  resources: Object.fromEntries(Object.entries(resources).map(([k, v]) => [k, v.dataModel])),
  jsonContext: ['https://www.w3.org/ns/activitystreams', urlJoin(CONFIG.BACKEND_URL, '/.well-known/context.jsonld')],
  returnFailedResources: true,
  // Replaces configureUserStorage(), fetchDataRegistry() and fetchTypeIndexes(),
  // loading the same things in parallel instead of one after another.
  plugins: [loadUserStorage()]
});
