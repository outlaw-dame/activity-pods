import React from 'react';
import { useNavigate } from 'react-router-dom';
import { useTranslate, useLocaleState } from 'react-admin';
import { Badge, Box, List, ListItem, ListItemButton, Avatar, ListItemAvatar, ListItemText } from '@mui/material';
import makeStyles from '@mui/styles/makeStyles';
import FolderIcon from '@mui/icons-material/Folder';
import SettingsIcon from '@mui/icons-material/Settings';
import PageHeader from '../../layout/PageHeader';
import { surfaceSx } from '../../config/tokens';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { useContainers, useGetPrefixFromUri } from '@semapps/semantic-data-provider';

const useStyles = makeStyles(() => ({
  listItem: {
    ...surfaceSx,
    borderRadius: 16,
    padding: 0,
    marginBottom: 8,
    overflow: 'hidden'
  },
  listItemText: {
    overflow: 'hidden',
    whiteSpace: 'nowrap',
    textOverflow: 'ellipsis',
    marginRight: 32
  }
}));

const DataListPage = () => {
  useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const navigate = useNavigate();
  const classes = useStyles();
  const [locale] = useLocaleState();
  const getPrefixFromUri = useGetPrefixFromUri();
  const developerMode = !!localStorage.getItem('developer_mode');
  const containers = useContainers(undefined, '@pod');

  return (
    <>
      <PageHeader title={translate('app.dashboard.page_data')} />
      <Box>
        <List disablePadding>
          {containers
            ?.filter(container => !container.private || developerMode)
            .map(container => (
              <ListItem className={classes.listItem} key={container.uri}>
                <ListItemButton onClick={() => navigate(`/data/${encodeURIComponent(String(container.uri))}`)}>
                  <ListItemAvatar>
                    {container.private === true ? (
                      <Badge
                        badgeContent={<SettingsIcon sx={{ width: 16, height: 16, color: 'grey' }} />}
                        overlap="circular"
                        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
                      >
                        <Avatar>
                          <FolderIcon />
                        </Avatar>
                      </Badge>
                    ) : (
                      <Avatar>
                        <FolderIcon />
                      </Avatar>
                    )}
                  </ListItemAvatar>
                  <ListItemText
                    primary={container.label?.[locale] || container.label?.en}
                    secondary={container.types?.map(uri => getPrefixFromUri(uri)).join(', ')}
                    className={classes.listItemText}
                  />
                </ListItemButton>
              </ListItem>
            ))}
        </List>
      </Box>
    </>
  );
};

export default DataListPage;
