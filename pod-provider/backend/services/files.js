const urlJoin = require('url-join');
const { ControlledContainerMixin, MimeTypesMixin } = require('@semapps/ldp');
const CONFIG = require('../config/config');
const { readMediaPrivacySettings } = require('../utils/media-privacy-settings.mts');

/**
 * Uploads are private to the pod owner until a post shares them. When a post
 * attaches a file, MediaAudienceMiddleware grants the post's audience read
 * access (anonymous read for public posts). POD_UPLOADS_PUBLIC_BY_DEFAULT=true
 * restores the old world-readable default for apps that still depend on it.
 */
const newFilePermissions = () => (readMediaPrivacySettings().uploadsPublicByDefault ? { anon: { read: true } } : {});

module.exports = {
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
      accepted: ['image/*', 'video/*']
    }
  }
};
