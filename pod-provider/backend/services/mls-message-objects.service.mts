/**
 * The Pod container of the MLS messages its owner's devices send (see lib/mls-containers.mts).
 * Owner only: no one else gets read rights on the container or on what is posted in it.
 */
import { ControlledContainerMixin } from '@semapps/ldp';
import { MLS_MESSAGES_PATH, MLS_MESSAGES_SERVICE, MLS_MESSAGES_TYPES } from '../lib/mls-containers.mts';

export const MlsMessageObjectsService = {
  name: MLS_MESSAGES_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: MLS_MESSAGES_PATH,
    acceptedTypes: MLS_MESSAGES_TYPES,
    excludeFromMirror: true,
    permissions: {},
    newResourcesPermissions: {},
    typeIndex: 'private'
  }
};

// Moleculer's service loader reads the default export.
export default MlsMessageObjectsService;
