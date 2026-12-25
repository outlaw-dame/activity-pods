/**
 * The Pod container of the KeyPackages its owner's devices publish (see lib/mls-containers.mts).
 * Each KeyPackage is readable by anyone, as the spec expects: others fetch it to add the owner to a group.
 */
import { ControlledContainerMixin } from '@semapps/ldp';
import { MLS_KEY_PACKAGES_PATH, MLS_KEY_PACKAGES_SERVICE, MLS_KEY_PACKAGES_TYPES } from '../lib/mls-containers.mts';

export const MlsKeyPackageObjectsService = {
  name: MLS_KEY_PACKAGES_SERVICE,
  mixins: [ControlledContainerMixin],
  settings: {
    path: MLS_KEY_PACKAGES_PATH,
    acceptedTypes: MLS_KEY_PACKAGES_TYPES,
    excludeFromMirror: true,
    permissions: {},
    newResourcesPermissions: {
      anon: {
        read: true
      }
    },
    typeIndex: 'public'
  }
};

// Moleculer's service loader reads the default export.
export default MlsKeyPackageObjectsService;
