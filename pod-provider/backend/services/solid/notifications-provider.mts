import { createRequire } from 'node:module';
import { NotificationsProviderService } from '@semapps/solid';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as {
  BASE_URL: string;
  AUTH_ACCOUNTS_DATASET: string;
  QUEUE_SERVICE_URL: string;
};

export const SolidNotificationsProviderService = {
  mixins: [NotificationsProviderService],
  settings: {
    baseUrl: CONFIG.BASE_URL,
    settingsDataset: CONFIG.AUTH_ACCOUNTS_DATASET,
    queueServiceUrl: CONFIG.QUEUE_SERVICE_URL
  }
};

// Moleculer's service loader reads the default export.
export default SolidNotificationsProviderService;
