import React from 'react';
import { useGetList, useTranslate } from 'react-admin';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import Header from '../../common/Header';
import RegisteredApps from './RegisteredApps';
import AvailableApps from './AvailableApps';
import useProviderApps from '../../hooks/useProviderApps';
import { isLocalURL } from '../../utils';
import { mergeApps } from '../../utils/providerApps';
import type { JsonLdDocument } from '../../hooks/useAccessNeeds';

const ApplicationsPage = () => {
  const { identity } = useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const { data: registeredApps, isLoading: isRegisteredAppsLoading } = useGetList<JsonLdDocument>('App', {
    pagination: { page: 1, perPage: Infinity }
  });
  const providerApps = useProviderApps();
  const language = identity?.webIdData?.['schema:knowsLanguage'];
  const { data: appsInLanguage } = useGetList<JsonLdDocument>('TrustedApp', {
    filter: { 'dc:language': language },
    pagination: { page: 1, perPage: Infinity }
  });
  // The directory has no apps in some languages: an app in the provider's language is better than an empty page.
  const { data: appsInDefaultLanguage } = useGetList<JsonLdDocument>(
    'TrustedApp',
    { filter: { 'dc:language': CONFIG.DEFAULT_LOCALE }, pagination: { page: 1, perPage: Infinity } },
    { enabled: appsInLanguage?.length === 0 && language !== CONFIG.DEFAULT_LOCALE }
  );
  const directoryApps = appsInLanguage?.length ? appsInLanguage : appsInDefaultLanguage;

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
