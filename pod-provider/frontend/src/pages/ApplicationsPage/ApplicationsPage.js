import React from 'react';
import { useGetList, useTranslate } from 'react-admin';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import Header from '../../common/Header';
import RegisteredApps from './RegisteredApps';
import AvailableApps from './AvailableApps';
import useProviderApps from '../../hooks/useProviderApps';
import { isLocalURL } from '../../utils';
import { mergeApps } from '../../utils/providerApps';

const ApplicationsPage = () => {
  const { identity } = useCheckAuthenticated();
  const translate = useTranslate();
  const { data: registeredApps, isLoading: isRegisteredAppsLoading } = useGetList('App', {
    page: 1,
    perPage: Infinity
  });
  const providerApps = useProviderApps();
  const { data: directoryApps } = useGetList('TrustedApp', {
    filter: { 'dc:language': identity?.webIdData?.['schema:knowsLanguage'] },
    page: 1,
    perPage: Infinity
  });

  if (isRegisteredAppsLoading) return null;

  // The provider's own apps don't wait for the public directory. A local provider doesn't offer the directory's apps,
  // which can't reach it.
  const trustedApps = mergeApps(providerApps, directoryApps);
  const availableApps = isLocalURL(CONFIG.BACKEND_URL) ? providerApps : trustedApps;

  return (
    <>
      <Header title="app.titles.applications" />
      <RegisteredApps registeredApps={registeredApps} trustedApps={trustedApps} />
      <AvailableApps registeredApps={registeredApps} trustedApps={availableApps} />
    </>
  );
};

export default ApplicationsPage;
