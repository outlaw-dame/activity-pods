import React from 'react';
import { useTranslate } from 'react-admin';
import { Box, Typography, Grid } from '@mui/material';
import ApplicationCard from './ApplicationCard';

const AvailableApps = ({ registeredApps, trustedApps }) => {
  const translate = useTranslate();

  // Filter out applications which are already registered
  const availableApps = trustedApps?.filter(
    trustedApp => !registeredApps.some(registerApp => registerApp.id === trustedApp.id)
  );

  if (availableApps?.length === 0) return null;

  return (
    <>
      <Typography variant="h2" component="h2" noWrap>
        {translate('app.page.available_apps')}
      </Typography>
      <Box mt={1}>
        <Grid container spacing={1}>
          {availableApps.map(app => (
            <Grid item xs={12} sm={6} key={app.id}>
              <ApplicationCard app={app} isTrustedApp isRegistered={false} />
            </Grid>
          ))}
        </Grid>
      </Box>
    </>
  );
};

export default AvailableApps;
