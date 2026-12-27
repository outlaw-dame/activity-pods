import React from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
// Sets the colors before the app itself has loaded, so a dark page doesn't start with a white flash.
import './config/colorMode';

import canonicalAddress from './canonicalAddress';

const moveTo = typeof CONFIG !== 'undefined' ? canonicalAddress(CONFIG.APP_URL, window.location) : null;

if (moveTo) {
  // The app lives at another address: go there rather than start here.
  window.location.replace(moveTo);
} else if (typeof CONFIG !== 'undefined') {
  // If the global CONFIG object is not set, it means the backend is offline
  import('./App').then(({ default: App }) => {
    const root = createRoot(document.getElementById('root')!);
    root.render(<App />);
  });
} else {
  document.getElementById('root')!.innerHTML =
    '<p>The Pod provider is currently offline. We apologize for the inconvenience.</p>';
}
