import urlJoin from 'url-join';
import { dataProvider } from '@semapps/semantic-data-provider';
import type { Configuration, DataModel } from '@semapps/semantic-data-provider';
import * as resources from '../resources';
import dataServers from './dataServers';
import loadUserStorage from './loadUserStorage';

/** The part of a resource definition read here: what the data provider fetches for it. */
interface ResourceWithDataModel {
  dataModel: DataModel;
}
const resourceDefinitions: Record<string, ResourceWithDataModel> = resources;

/**
 * What the data provider is started with. SemApps' Configuration type describes it once it has started: it makes
 * the httpClient and loads the ontologies itself, and lets a data server leave out its containers (./dataServers).
 */
export type DataProviderSettings = Omit<Configuration, 'httpClient' | 'ontologies' | 'dataServers'> & {
  dataServers: typeof dataServers;
  returnFailedResources?: boolean;
};

const settings: DataProviderSettings = {
  dataServers,
  resources: Object.fromEntries(Object.entries(resourceDefinitions).map(([k, v]) => [k, v.dataModel])),
  jsonContext: ['https://www.w3.org/ns/activitystreams', urlJoin(CONFIG.BACKEND_URL, '/.well-known/context.jsonld')],
  returnFailedResources: true,
  // Replaces configureUserStorage(), fetchDataRegistry() and fetchTypeIndexes(),
  // loading the same things in parallel instead of one after another.
  plugins: [loadUserStorage()]
};

export default dataProvider(settings as Configuration);
