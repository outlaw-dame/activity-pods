import React, { useState, useCallback } from 'react';
import { Button, useTranslate, useGetOne, useDataProvider, useNotify } from 'react-admin';
import { Menu, MenuItem, ListItemIcon } from '@mui/material';
import AppsIcon from '@mui/icons-material/Apps';
import CheckBoxIcon from '@mui/icons-material/CheckBox';
import CheckBoxOutlineBlankIcon from '@mui/icons-material/CheckBoxOutlineBlank';
import { triple, namedNode } from '@rdfjs/data-model';
import { arrayOf } from '../../utils';
import type { MouseEvent } from 'react';
import type { MenuItemProps } from '@mui/material';
import type { ButtonProps } from 'react-admin';
import type { JsonLdDocument } from '../../hooks/useAccessNeeds';

const AppMenuItem = ({ appUri, isDefault, ...rest }: { appUri: string; isDefault: boolean } & MenuItemProps) => {
  const { data: app, isLoading } = useGetOne('App', { id: appUri });
  if (isLoading) return null;
  return (
    <MenuItem {...rest}>
      <ListItemIcon>{isDefault ? <CheckBoxIcon /> : <CheckBoxOutlineBlankIcon />}</ListItemIcon>
      {app.name}
    </MenuItem>
  );
};

interface SetDefaultAppButtonProps {
  /** An interop:TypeRegistration with its apods:availableApps and apods:defaultApp. */
  typeRegistration: JsonLdDocument;
  refetch: () => unknown;
  color?: ButtonProps['color'];
}

const SetDefaultAppButton = ({ typeRegistration, refetch, color }: SetDefaultAppButtonProps) => {
  const translate = useTranslate();
  const notify = useNotify();
  const dataProvider = useDataProvider();
  const [anchorEl, setAnchorEl] = useState<HTMLElement | null>(null);

  const handleOpen = (event: MouseEvent<HTMLButtonElement>) => setAnchorEl(event.currentTarget);
  const handleClose = () => setAnchorEl(null);

  const selectDefaultApp = useCallback(
    async (appUri: string) => {
      await dataProvider.patch('TypeRegistration', {
        id: typeRegistration.id,
        triplesToAdd: [
          triple(
            namedNode(typeRegistration.id),
            namedNode('http://activitypods.org/ns/core#defaultApp'),
            namedNode(appUri)
          )
        ],
        triplesToRemove: [
          triple(
            namedNode(typeRegistration.id),
            namedNode('http://activitypods.org/ns/core#defaultApp'),
            namedNode(typeRegistration['apods:defaultApp'])
          )
        ]
      });

      await refetch();

      notify('app.message.default_app_changed', { type: 'success' });

      setAnchorEl(null);
    },
    [dataProvider, typeRegistration, setAnchorEl, notify, refetch]
  );

  return (
    <>
      <Button label={translate('app.action.set_default_app')} color={color} onClick={handleOpen}>
        <AppsIcon />
      </Button>
      <Menu anchorEl={anchorEl} open={!!anchorEl} onClose={handleClose}>
        {arrayOf(typeRegistration['apods:availableApps']).map(appUri => (
          <AppMenuItem
            key={appUri}
            appUri={appUri}
            isDefault={appUri === typeRegistration['apods:defaultApp']}
            onClick={() => selectDefaultApp(appUri)}
          />
        ))}
      </Menu>
    </>
  );
};

export default SetDefaultAppButton;
