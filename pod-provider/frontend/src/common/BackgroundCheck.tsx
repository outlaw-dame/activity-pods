import { useCallback, useEffect, useState, useLayoutEffect } from 'react';
import type { ReactNode } from 'react';
import urlJoin from 'url-join';
import ErrorMessage from './ErrorMessage';

const BackgroundChecks = ({ children }: { children?: ReactNode }) => {
  const [isOnline, setIsOnline] = useState<boolean>();

  const checkBackendStatus = useCallback(async () => {
    // Only proceed if the tab is visible
    if (!document.hidden) {
      try {
        const response = await fetch(urlJoin(CONFIG.BACKEND_URL, '.well-known/config.js'));
        setIsOnline(response.ok);
      } catch (e) {
        setIsOnline(false);
      }
    }
  }, [setIsOnline, document]);

  // Check backend status on first load and every 2 minutes
  useEffect(() => {
    checkBackendStatus();
    const timerId = setInterval(checkBackendStatus, 120000);
    return () => clearInterval(timerId);
  }, [checkBackendStatus]);

  // Check backend status when the tab change
  useLayoutEffect(() => {
    document.addEventListener('visibilitychange', checkBackendStatus);
    return () => document.removeEventListener('visibilitychange', checkBackendStatus);
  }, [checkBackendStatus]);

  if (isOnline === true) {
    // An unkeyed fragment returned by a component renders exactly like its children.
    return <>{children}</>;
  } else if (isOnline === false) {
    return <ErrorMessage message="app.message.backend_offline" />;
  }
  {
    return null;
  }
};

export default BackgroundChecks;
