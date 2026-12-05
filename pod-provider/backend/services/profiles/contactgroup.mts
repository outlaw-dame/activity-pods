import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import { ControlledContainerMixin } from '@semapps/ldp';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { SHAPE_REPOSITORY_URL: string };

export const ContactGroupService = {
  name: 'profiles.contactgroup',
  mixins: [ControlledContainerMixin],
  settings: {
    // ControlledContainerMixin settings
    acceptedTypes: ['vcard:Group'],
    shapeTreeUri: urlJoin(CONFIG.SHAPE_REPOSITORY_URL, 'shapetrees/vcard/Group'),
    permissions: {},
    newResourcesPermissions: {},
    typeIndex: 'public'
  }
};

// Moleculer's service loader reads the default export.
export default ContactGroupService;
