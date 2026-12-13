import React from 'react';
import { useTranslate } from 'react-admin';
import { Box, Typography } from '@mui/material';
import AddAPhotoIcon from '@mui/icons-material/AddAPhoto';
import { ImageInput } from '@semapps/input-components';
import { IMAGE_DROPZONE_OPTIONS, PROFILE_PICTURE_INPUT_STYLE } from '../dropzoneOptions';

const ChoosePicturePlaceholder = () => {
  const translate = useTranslate();
  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1, py: 2 }}>
      <AddAPhotoIcon fontSize="large" color="primary" />
      <Typography variant="button" color="primary">
        {translate('app.action.choose_profile_picture')}
      </Typography>
    </Box>
  );
};

/**
 * Profile picture field used on sign-up and on both profile pages: a box that reads as something
 * to tap, with the file input on top of it.
 */
const ProfilePictureInput = ({ children, sx, ...props }) => (
  <ImageInput
    label="app.input.profile_picture"
    accept="image/*"
    options={IMAGE_DROPZONE_OPTIONS}
    inputProps={{ style: PROFILE_PICTURE_INPUT_STYLE }}
    placeholder={<ChoosePicturePlaceholder />}
    sx={{
      '& .RaFileInput-dropZone': {
        position: 'relative',
        border: '2px dashed',
        borderColor: 'primary.main',
        borderRadius: 2,
        backgroundColor: 'action.hover'
      },
      ...sx
    }}
    {...props}
  >
    {children}
  </ImageInput>
);

export default ProfilePictureInput;
