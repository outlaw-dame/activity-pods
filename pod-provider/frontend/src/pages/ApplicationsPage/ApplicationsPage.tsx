import React from 'react';
import { useGetList, useTranslate } from 'react-admin';
import type { GetListParams } from 'react-admin';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import Header from '../../common/Header';
import RegisteredApps from './RegisteredApps';
import AvailableApps from './AvailableApps';
import useProviderApps from '../../hooks/useProviderApps';
import { isLocalURL } from '../../utils';
import { mergeApps } from '../../utils/providerApps';
import type { JsonLdDocument } from '../../hooks/useAccessNeeds';

// react-admin's useGetList reads `pagination`, not top-level `page` and `perPage`, so these two keys are ignored.
type ListParamsWithTopLevelPaging = Partial<GetListParams> & { page: number; perPage: number };

const ApplicationsPage = () => {
  const { identity } = useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const { data: registeredApps, isLoading: isRegisteredAppsLoading } = useGetList<JsonLdDocument>('App', {
    page: 1,
    perPage: Infinity
  } as ListParamsWithTopLevelPaging);
  const providerApps = useProviderApps();
  const { data: directoryApps } = useGetList<JsonLdDocument>('TrustedApp', {
    filter: { 'dc:language': identity?.webIdData?.['schema:knowsLanguage'] },
    page: 1,
    perPage: Infinity
  } as ListParamsWithTopLevelPaging);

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
