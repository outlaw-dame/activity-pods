import React, { useEffect, useMemo, useState } from 'react';
import { useLocaleState, useTranslate, fetchUtils } from 'react-admin';
import { Card, Typography, Button, Chip, IconButton } from '@mui/material';
import makeStyles from '@mui/styles/makeStyles';
import type { Theme } from '@mui/material/styles';
import DoneIcon from '@mui/icons-material/Done';
import CloudOffIcon from '@mui/icons-material/CloudOff';
import LoopIcon from '@mui/icons-material/Loop';
import SettingsIcon from '@mui/icons-material/Settings';
import { arraysEqual, getLangString } from '../../utils';
import { getAppLaunchUrl, isAppDescription } from '../../utils/providerApps';
import AppSettingsDialog from './AppSettingsDialog';
import type { JsonLdDocument } from '../../hooks/useAccessNeeds';

const useStyles = makeStyles((theme: Theme) => ({
  card: {
    backgroundColor: 'white',
    padding: 16,
    boxShadow: '0px 2px 1px -1px rgb(0 0 0 / 20%), 0px 1px 1px 0px rgb(0 0 0 / 14%), 0px 1px 3px 0px rgb(0 0 0 / 12%)',
    position: 'relative',
    paddingLeft: 82
  },
  logo: {
    position: 'absolute',
    top: 16,
    left: 16,
    width: 50,
    height: 50
  },
  title: {
    lineHeight: '25px',
    [theme.breakpoints.down('sm')]: {
      lineHeight: '20px',
      fontSize: '1.3rem'
    }
  },
  description: {
    marginTop: 12
  },
  url: {
    marginTop: 6,
    marginBottom: 12,
    color: 'grey[400]',
    fontStyle: 'italic'
  },
  appChip: {
    // backgroundColor: '#8bd78b',
    marginTop: 6,
    [theme.breakpoints.up('sm')]: {
      marginTop: 0,
      position: 'absolute',
      top: 16,
      right: 16
    }
  },
  link: {
    textDecoration: 'none'
  }
}));

interface ApplicationCardProps {
  /** An app's JSON-LD description (interop:Application), as stored in the Pod or listed by a directory. */
  app: JsonLdDocument;
  isTrustedApp: boolean;
  isRegistered: boolean;
}

const ApplicationCard = ({ app, isTrustedApp, isRegistered }: ApplicationCardProps) => {
  const [openSettings, setOpenSettings] = useState(false);
  const [remoteApp, setRemoteApp] = useState<JsonLdDocument>();
  const [isOffline, setIsOffline] = useState(false);
  const classes = useStyles();
  const translate = useTranslate();
  const [locale] = useLocaleState();

  useEffect(() => {
    (async () => {
      try {
        // Don't use the data provider because we don't want to use the proxy
        const { json, status } = await fetchUtils.fetchJson(app.id);
        if (status === 200) {
          setRemoteApp(json);
        } else {
          setIsOffline(true);
        }
      } catch (e) {
        setIsOffline(true);
      }
    })();
  }, [app, setRemoteApp, setIsOffline]);

  // The Pod's stored copy of a registered app may be old: show the app's current name, picture and address.
  // isAppDescription is only true for a description whose id matches, so remoteApp is set there.
  const shownApp: JsonLdDocument = isAppDescription(remoteApp, app.id) ? remoteApp! : app;
  const thumbnail = shownApp['interop:applicationThumbnail'];
  // Where the app opens, which can be another address than its description's.
  const appDomain = new URL(shownApp['oidc:client_uri'] || app.id, app.id).host;
  const name = getLangString(shownApp['interop:applicationName'], locale);

  const isUpgradeRequired = useMemo(() => {
    if (remoteApp) {
      return !arraysEqual(app['interop:hasAccessNeedGroup'], remoteApp['interop:hasAccessNeedGroup']);
    }
  }, [app, remoteApp]);

  return (
    <Card className={classes.card}>
      <img src={thumbnail?.id || thumbnail} alt={name} className={classes.logo} />
      <Typography variant="h4" className={classes.title}>
        {name}
      </Typography>
      <Typography variant="body2" className={classes.description}>
        {getLangString(shownApp['interop:applicationDescription'], locale)}
      </Typography>
      <Typography variant="body2" className={classes.url}>
        {appDomain}
      </Typography>
      {isOffline ? (
        <Chip
          size="small"
          label={translate('app.message.offline')}
          color="error"
          icon={<CloudOffIcon />}
          className={classes.appChip}
          tabIndex={-1}
          aria-hidden="true"
        />
      ) : isUpgradeRequired ? (
        <Chip
          size="small"
          label={translate('app.message.upgrade_required')}
          color="warning"
          icon={<LoopIcon />}
          className={classes.appChip}
          tabIndex={-1}
          aria-hidden="true"
        />
      ) : (
        isTrustedApp && (
          <Chip
            size="small"
            label={translate('app.message.verified')}
            color="success"
            icon={<DoneIcon />}
            className={classes.appChip}
            tabIndex={-1}
            aria-hidden="true"
          />
        )
      )}
      <Button
        component={isOffline ? 'button' : 'a'}
        variant="contained"
        color="secondary"
        disabled={isOffline}
        href={isOffline ? undefined : getAppLaunchUrl(shownApp, CONFIG.BACKEND_URL)}
        target="_blank"
        rel="noopener noreferrer"
        className={classes.link}
      >
        {translate('app.action.open_app')}
      </Button>
      {isRegistered && (
        <IconButton onClick={() => setOpenSettings(true)} aria-label={translate('app.action.app_settings')}>
          <SettingsIcon />
        </IconButton>
      )}
      {openSettings && (
        <AppSettingsDialog
          // Offline, or until the app's own description has loaded and matches, show the locally-stored app.
          // The dialog loads an app's access needs once, so it starts afresh when the description arrives.
          key={isOffline || shownApp === app ? 'stored' : 'remote'}
          application={isOffline ? app : shownApp}
          open={openSettings}
          onClose={() => setOpenSettings(false)}
        />
      )}
    </Card>
  );
};

export default ApplicationCard;
