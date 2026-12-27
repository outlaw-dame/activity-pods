import React from 'react';
import type { ComponentType } from 'react';
import { TextInput, SimpleForm, Toolbar, SaveButton, useTranslate, ImageField } from 'react-admin';
import type { ToolbarProps } from 'react-admin';
import ProfilePictureInput from '../../common/inputs/ProfilePictureInput';
import AccountCircleIcon from '@mui/icons-material/AccountCircle';
import { Box, Button } from '@mui/material';
import ArrowBackIcon from '@mui/icons-material/ArrowBack';
import { Link } from 'react-router-dom';
import SimpleBox from '../../layout/SimpleBox';

// SimpleForm renders `component` with React.createElement, which also takes a tag name; its type lists components only.
const divComponent = 'div' as unknown as ComponentType<any>;

const ToolbarWithBackButton = (props: ToolbarProps) => {
  const translate = useTranslate();
  return (
    <Toolbar {...props} sx={{ display: 'flex', justifyContent: 'space-between', gap: 2, margin: 0 }}>
      <Link to="/login" style={{ textDecoration: 'none' }}>
        <Button
          variant="outlined"
          color="primary"
          startIcon={<ArrowBackIcon />}
          aria-label={translate('ra.action.back')}
        >
          {translate('ra.action.back')}
        </Button>
      </Link>
      <SaveButton />
    </Toolbar>
  );
};

const ProfileCreatePageView = () => {
  const translate = useTranslate();
  return (
    <SimpleBox
      title={translate('app.page.create_profile')}
      icon={<AccountCircleIcon />}
      text={translate('app.helper.create_profile')}
    >
      <SimpleForm toolbar={<ToolbarWithBackButton />} component={divComponent}>
        <TextInput source="vcard:given-name" fullWidth />
        <TextInput source="vcard:note" fullWidth />
        <ProfilePictureInput source="vcard:photo">
          <ImageField source="src" />
        </ProfilePictureInput>
      </SimpleForm>
    </SimpleBox>
  );
};

export default ProfileCreatePageView;
