import React, { useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useTranslate, useNotify } from 'react-admin';
import { Box, Typography, Grid } from '@mui/material';
import PageHeader from '../../layout/PageHeader';
import type { JsonLdDocument } from '../../hooks/useAccessNeeds';
import ApplicationCard from './ApplicationCard';

interface RegisteredAppsProps {
  registeredApps?: JsonLdDocument[];
  trustedApps?: JsonLdDocument[];
}

const RegisteredApps = ({ registeredApps, trustedApps }: RegisteredAppsProps) => {
  const notify = useNotify();
  const translate = useTranslate();
  const [searchParams] = useSearchParams();

  useEffect(() => {
    if (searchParams.has('removed')) {
      notify('app.notification.app_removed', { type: 'success' });
      window.history.replaceState(null, '', window.location.pathname);
    }
  }, [notify, searchParams]);

  return (
    <>
      <PageHeader title={translate('app.dashboard.page_apps')} />
      <Box mb={3}>
        {registeredApps?.length === 0 && <Typography mb={5}>{translate('app.message.no_app_registration')}</Typography>}
        <Grid container spacing={1}>
          {registeredApps?.map((registeredApp: JsonLdDocument) => {
            const isTrustedApp = 
              trustedApps?.some((trustedApp: JsonLdDocument) => trustedApp.id === registeredApp.id) || false;
            return (
              <Grid key={registeredApp.id} item xs={12} sm={6}>
                <ApplicationCard app={registeredApp} isTrustedApp={isTrustedApp} isRegistered />
              </Grid>
            );
          })}
        </Grid>
      </Box>
    </>
  );
};

export default RegisteredApps;
