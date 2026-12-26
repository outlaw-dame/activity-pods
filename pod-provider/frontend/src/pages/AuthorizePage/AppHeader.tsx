import React from 'react';
import { useLocaleState, useTranslate } from 'react-admin';
import DoneIcon from '@mui/icons-material/Done';
import { Typography, Box, Chip } from '@mui/material';
import makeStyles from '@mui/styles/makeStyles';
import { colors, radii } from '../../config/tokens';
import { getLangString } from '../../utils';
import { getAppThumbnail } from '../../utils/providerApps';
import type { JsonLdDocument } from '../../hooks/useAccessNeeds';

const useStyles = makeStyles(() => ({
  app: {
    padding: 15,
    paddingLeft: 70,
    position: 'relative',
    border: `1px solid ${colors.dark10}`,
    borderRadius: radii.control
  },
  appIcon: {
    position: 'absolute',
    top: 15,
    left: 15,
    width: 40,
    height: 40
  },
  appTitle: {
    lineHeight: 1,
    marginBottom: 8
  },
  appChip: {
    marginTop: 8
  },
  appUrl: {
    marginTop: 5,
    color: colors.text,
    fontStyle: 'italic'
  },
  button: {
    marginLeft: 10
  }
}));

interface AppHeaderProps {
  /** The app's JSON-LD description (interop:Application). */
  application: JsonLdDocument;
  isTrustedApp: boolean;
}

const AppHeader = ({ application, isTrustedApp }: AppHeaderProps) => {
  const classes = useStyles();
  const translate = useTranslate();
  const [locale] = useLocaleState();
  const name = getLangString(application['interop:applicationName'], locale);

  return (
    <Box pt={1} pb={0}>
      <div className={classes.app}>
        <img src={getAppThumbnail(application)} alt={name} className={classes.appIcon} />
        <Typography variant="h4" className={classes.appTitle}>
          {name}
        </Typography>
        <Typography variant="body2">{getLangString(application['interop:applicationDescription'], locale)}</Typography>
        <Typography variant="body2" className={classes.appUrl}>
          {new URL(application.id).host}
        </Typography>
        {isTrustedApp && (
          <Chip
            size="small"
            label={translate('app.message.verified_app')}
            color="success"
            icon={<DoneIcon />}
            className={classes.appChip}
          />
        )}
      </div>
    </Box>
  );
};

export default AppHeader;
