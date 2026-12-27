import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslate } from 'react-admin';
import { useFormContext, useWatch } from 'react-hook-form';
import type { MouseEvent, ReactNode } from 'react';
import type { ImageInputProps } from 'react-admin';
import { Box, Typography } from '@mui/material';
import AddAPhotoIcon from '@mui/icons-material/AddAPhoto';
import { ImageInput } from '@semapps/input-components';
import { PROFILE_PICTURE_INPUT_STYLE, withImageDropzoneOptions } from '../dropzoneOptions';
import ProfilePictureCropDialog from './ProfilePictureCropDialog';

// Clear the input on each tap so picking the same file again (after removing it) still fires a
// change. react-dropzone does this in its own picker opener, which a direct tap bypasses.
const clearSelection = (event: MouseEvent<HTMLInputElement>) => {
  event.currentTarget.value = '';
};

const PROFILE_PICTURE_INPUT_PROPS = { style: PROFILE_PICTURE_INPUT_STYLE, onClick: clearSelection };

/** The value react-admin's file inputs keep for a picked file. */
export const toFileValue = (file: File) => ({ rawFile: file, src: URL.createObjectURL(file), title: file.name });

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
 * to tap, with the file input on top of it. After a photo is picked, a dialog lets the person
 * drag and zoom it inside a round frame (or fit the whole photo), and the field then holds a small
 * square image instead of the original upload.
 */
type ProfilePictureInputProps = Omit<ImageInputProps, 'children'> & { children?: ReactNode };

const ProfilePictureInput = ({ children, sx, source, ...props }: ProfilePictureInputProps) => {
  const { setValue } = useFormContext();
  const value = useWatch({ name: source });
  const [pendingFile, setPendingFile] = useState<File | null>(null);
  // What the field held before the current pick, restored when the person cancels the dialog.
  // react-admin stores the raw pick and then calls onDrop in the same event, before React
  // re-renders, so at onDrop time this still holds the earlier value. It is not updated while the
  // dialog is open, because the field then holds the raw pick.
  const committedValue = useRef(value);
  const previousValue = useRef(value);
  useEffect(() => {
    if (!pendingFile) committedValue.current = value;
  }, [value, pendingFile]);

  const settle = useCallback(
    (next: unknown, { dirty = true }: { dirty?: boolean } = {}) => {
      setValue(source, next, { shouldDirty: dirty, shouldTouch: dirty });
      setPendingFile(null);
    },
    [setValue, source]
  );

  const dropzoneOptions = useMemo(
    () =>
      withImageDropzoneOptions({
        onDrop: (acceptedFiles: File[] | undefined) => {
          const file = acceptedFiles?.[0];
          if (!(file instanceof File) || !file.type?.startsWith('image/')) return;
          previousValue.current = committedValue.current;
          setPendingFile(file);
        }
      }),
    []
  );

  return (
    <>
      <ImageInput
        source={source}
        label="app.input.profile_picture"
        accept="image/*"
        options={dropzoneOptions}
        inputProps={PROFILE_PICTURE_INPUT_PROPS}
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
      <ProfilePictureCropDialog
        file={pendingFile}
        onApply={cropped => settle(toFileValue(cropped))}
        onKeepOriginal={original => settle(toFileValue(original))}
        onCancel={() => settle(previousValue.current, { dirty: false })}
      />
    </>
  );
};

export default ProfilePictureInput;
