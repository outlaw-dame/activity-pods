import { TypeIndexesService } from '@semapps/solid';

export const SolidTypeIndexesService = {
  mixins: [TypeIndexesService]
};

// Moleculer's service loader reads the default export.
export default SolidTypeIndexesService;
