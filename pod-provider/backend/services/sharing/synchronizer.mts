import { SynchronizerService } from '@semapps/sync';

export const SharingSynchronizerService = {
  mixins: [SynchronizerService],
  settings: {
    podProvider: true,
    mirrorGraph: false,
    synchronizeContainers: false,
    attachToLocalContainers: true
  }
};

// Moleculer's service loader reads the default export.
export default SharingSynchronizerService;
