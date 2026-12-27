import React, { useCallback, useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTranslate, useGetIdentity, useLocaleState } from 'react-admin';
import {
  Box,
  Badge,
  List,
  ListItem,
  ListItemButton,
  Avatar,
  ListItemAvatar,
  ListItemText,
  Dialog,
  useMediaQuery
} from '@mui/material';
import makeStyles from '@mui/styles/makeStyles';
import type { Theme } from '@mui/material/styles';
import InsertDriveFileIcon from '@mui/icons-material/InsertDriveFile';
import CachedIcon from '@mui/icons-material/Cached';
import { useContainerByUri, useCompactPredicate } from '@semapps/semantic-data-provider';
import ListView from '../../layout/ListView';
import ResourceCard from '../../common/cards/ResourceCard';
import BackButton from '../../common/buttons/BackButton';
import { arrayOf } from '../../utils';
import { colors } from '../../config/tokens';

const useStyles = makeStyles(() => ({
  listItem: {
    backgroundColor: colors.card,
    padding: 0,
    marginBottom: 8,
    boxShadow: '0px 2px 1px -1px rgb(0 0 0 / 20%), 0px 1px 1px 0px rgb(0 0 0 / 14%), 0px 1px 3px 0px rgb(0 0 0 / 12%)'
  },
  listItemText: {
    overflow: 'hidden',
    whiteSpace: 'nowrap',
    textOverflow: 'ellipsis',
    marginRight: 32
  }
}));

/** A resource of the Pod, as JSON-LD: any predicate may be there. */
type JsonLdResource = Record<string, any>;

// useCompactPredicate skips an unset predicate in its own code; its declared type only takes a string.
const useOptionalCompactPredicate = useCompactPredicate as (
  predicate: string | undefined,
  context?: string | string[] | Record<string, string>
) => string | undefined;

// ResourceCard reads labelPredicate as a key, so it also takes none; its type wants one.
const ResourceCardWithOptionalLabel = ResourceCard as (props: {
  resource: JsonLdResource | null | undefined;
  labelPredicate?: string;
}) => ReturnType<typeof ResourceCard>;

interface DataContainerScreenProps {
  containerData: JsonLdResource;
}

const DataContainerScreen = ({ containerData }: DataContainerScreenProps) => {
  const { data: identity } = useGetIdentity();
  const classes = useStyles();
  const navigate = useNavigate();
  const translate = useTranslate();
  const [selected, setSelected] = useState<JsonLdResource | null>();
  const [locale] = useLocaleState();
  const developerMode = !!localStorage.getItem('developer_mode');
  const xs = useMediaQuery((theme: Theme) => theme.breakpoints.down('sm'), { noSsr: true });

  const container = useContainerByUri(containerData.id || containerData['@id']);
  const labelPredicate = useOptionalCompactPredicate(container?.labelPredicate, containerData['@context']);

  const onSelect = useCallback(
    (resource: JsonLdResource) => {
      if (developerMode) {
        navigate(`/data/${encodeURIComponent(resource.id || resource['@id'])}`);
      } else {
        setSelected(resource);
      }
    },
    [developerMode, navigate, setSelected]
  );

  const resources = arrayOf(containerData['ldp:contains']);

  if (!container) return null;

  return (
    <ListView
      title={container.label![locale] || container.label!.en || containerData.id || containerData['@id']}
      actions={[
        <BackButton to="/data" /> /*<SetDefaultAppButton typeRegistration={typeRegistration} refetch={refetch} />*/
      ]}
      asides={
        selected && !xs ? [<ResourceCardWithOptionalLabel resource={selected} labelPredicate={labelPredicate} />] : null
      }
    >
      <Box>
        <List>
          {resources.length === 0 && translate('ra.navigation.no_results')}
          {resources.map(resource => {
            const resourceUri = resource.id || resource['@id'];
            const isLocal = resourceUri.startsWith(identity?.id);
            const label = labelPredicate && resource[labelPredicate];
            return (
              <ListItem className={classes.listItem} key={resourceUri}>
                <ListItemButton onClick={() => onSelect(resource)}>
                  <ListItemAvatar>
                    {isLocal ? (
                      <Avatar>
                        <InsertDriveFileIcon />
                      </Avatar>
                    ) : (
                      <Badge
                        badgeContent={<CachedIcon sx={{ width: 16, height: 16, color: 'grey' }} />}
                        overlap="circular"
                        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
                      >
                        <Avatar>
                          <InsertDriveFileIcon />
                        </Avatar>
                      </Badge>
                    )}
                  </ListItemAvatar>
                  <ListItemText
                    primary={label || resourceUri}
                    secondary={label ? resourceUri : undefined}
                    className={classes.listItemText}
                  />
                </ListItemButton>
              </ListItem>
            );
          })}
        </List>
      </Box>
      {xs && (
        <Dialog fullWidth open={!!selected} onClose={() => setSelected(null)}>
          {/* While the dialog closes the selection is already cleared; ResourceCard then renders nothing. */}
          <ResourceCardWithOptionalLabel resource={selected} /*typeRegistration={typeRegistration}*/ />
        </Dialog>
      )}
    </ListView>
  );
};

export default DataContainerScreen;
