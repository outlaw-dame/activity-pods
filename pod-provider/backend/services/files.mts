import { createRequire } from 'node:module';
import urlJoin from 'url-join';
import { ControlledContainerMixin, MimeTypesMixin } from '@semapps/ldp';
import { readMediaPrivacySettings } from '../utils/media-privacy-settings.mts';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { SHAPE_REPOSITORY_URL: string };

/**
 * Uploads are private to the pod owner until a post shares them. When a post
 * attaches a file, MediaAudienceMiddleware grants the post's audience read
 * access (anonymous read for public posts). POD_UPLOADS_PUBLIC_BY_DEFAULT=true
 * restores the old world-readable default for apps that still depend on it.
 */
const newFilePermissions = () => (readMediaPrivacySettings().uploadsPublicByDefault ? { anon: { read: true } } : {});

export const FilesService = {
  name: 'files',
  mixins: [ControlledContainerMixin, MimeTypesMixin],
  settings: {
    acceptedTypes: ['semapps:File'],
    shapeTreeUri: urlJoin(CONFIG.SHAPE_REPOSITORY_URL, 'shapetrees/File'),
    excludeFromMirror: true,
    newResourcesPermissions: newFilePermissions(),
    typeIndex: 'public',
    // MimeTypesMixin settings
    mimeTypes: {
      accepted: ['image/*', 'video/*', 'audio/*', 'text/vtt']
    }
  }
};

// Moleculer's service loader reads the default export.
export default FilesService;
