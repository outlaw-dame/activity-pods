import React, { useCallback, useEffect, useState } from 'react';
import { useTranslate } from 'react-admin';
import Cropper from 'react-easy-crop';
import type { Area, MediaSize, Point } from 'react-easy-crop';
import {
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  Slider,
  Stack,
  Typography,
  useMediaQuery,
  useTheme
} from '@mui/material';
import ZoomOutIcon from '@mui/icons-material/ZoomOut';
import ZoomInIcon from '@mui/icons-material/ZoomIn';
import FitScreenIcon from '@mui/icons-material/FitScreen';
import { cropToSquareFile } from '../../utils/cropImage';

export const MAX_ZOOM = 4;
const ZOOM_STEP = 0.05;
const CENTER = Object.freeze({ x: 0, y: 0 });

/**
 * Zoom at which the whole photo fits inside the square, with the short side padded.
 * A square photo fits at 1; a 4:3 photo at 0.75.
 */
export const fitZoom = (width: number, height: number) => {
  if (!(width > 0) || !(height > 0)) return 1;
  return Math.min(width, height) / Math.max(width, height);
};

/**
 * Lets the person drag and zoom the photo they picked inside a round frame, or zoom out so the
 * whole photo fits. "Use photo as is" keeps the original file untouched (for an animated GIF, say).
 */
interface ProfilePictureCropDialogProps {
  /** The picked photo; the dialog is open while it is set. */
  file: File | null;
  onApply: (cropped: File) => void;
  onKeepOriginal: (original: File) => void;
  onCancel: () => void;
}

const ProfilePictureCropDialog = ({ file, onApply, onKeepOriginal, onCancel }: ProfilePictureCropDialogProps) => {
  const translate = useTranslate();
  const theme = useTheme();
  const fullScreen = useMediaQuery(theme.breakpoints.down('sm'));
  const [imageSrc, setImageSrc] = useState<string | null>(null);
  const [crop, setCrop] = useState<Point>(CENTER);
  const [zoom, setZoom] = useState(1);
  const [minZoom, setMinZoom] = useState(1);
  const [areaPixels, setAreaPixels] = useState<Area | null>(null);
  const [isSaving, setIsSaving] = useState(false);
  const [error, setError] = useState(false);

  useEffect(() => {
    if (!file) return undefined;
    const url = URL.createObjectURL(file);
    setImageSrc(url);
    setCrop(CENTER);
    setZoom(1);
    setMinZoom(1);
    setAreaPixels(null);
    setError(false);
    return () => URL.revokeObjectURL(url);
  }, [file]);

  const onMediaLoaded = useCallback(({ naturalWidth, naturalHeight }: MediaSize) => {
    setMinZoom(fitZoom(naturalWidth, naturalHeight));
  }, []);

  const onCropComplete = useCallback((_area: Area, pixels: Area) => setAreaPixels(pixels), []);

  const fitWholePhoto = () => {
    setZoom(minZoom);
    setCrop(CENTER);
  };

  const apply = async () => {
    if (!imageSrc || !areaPixels) return;
    setIsSaving(true);
    setError(false);
    try {
      const cropped = await cropToSquareFile(imageSrc, areaPixels, file?.name);
      onApply(cropped);
    } catch (e) {
      setError(true);
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <Dialog
      open={Boolean(file)}
      onClose={isSaving ? undefined : onCancel}
      fullScreen={fullScreen}
      fullWidth
      maxWidth="sm"
      aria-labelledby="profile-picture-crop-title"
    >
      <DialogTitle id="profile-picture-crop-title">{translate('app.action.adjust_profile_picture')}</DialogTitle>
      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
        <Typography variant="body2" color="text.secondary">
          {translate('app.helper.adjust_profile_picture')}
        </Typography>
        <Box
          sx={{
            position: 'relative',
            width: '100%',
            height: fullScreen ? 'min(70vh, 100vw)' : 360,
            backgroundColor: 'grey.900',
            borderRadius: 1,
            overflow: 'hidden',
            touchAction: 'none'
          }}
        >
          {imageSrc && (
            <Cropper
              image={imageSrc}
              crop={crop}
              zoom={zoom}
              minZoom={minZoom}
              maxZoom={MAX_ZOOM}
              zoomSpeed={0.5}
              aspect={1}
              cropShape="round"
              showGrid={false}
              restrictPosition={zoom >= 1}
              onCropChange={setCrop}
              onZoomChange={setZoom}
              onCropComplete={onCropComplete}
              onMediaLoaded={onMediaLoaded}
            />
          )}
        </Box>
        <Stack direction="row" alignItems="center" spacing={1}>
          <IconButton
            aria-label={translate('app.action.zoom_out')}
            onClick={() => setZoom(z => Math.max(minZoom, z - 0.25))}
            disabled={zoom <= minZoom}
          >
            <ZoomOutIcon />
          </IconButton>
          <Slider
            value={zoom}
            min={minZoom}
            max={MAX_ZOOM}
            step={ZOOM_STEP}
            onChange={(_e, value) => setZoom(Array.isArray(value) ? value[0] : value)}
            aria-label={translate('app.input.zoom')}
            sx={{ flex: 1 }}
          />
          <IconButton
            aria-label={translate('app.action.zoom_in')}
            onClick={() => setZoom(z => Math.min(MAX_ZOOM, z + 0.25))}
            disabled={zoom >= MAX_ZOOM}
          >
            <ZoomInIcon />
          </IconButton>
          {minZoom < 1 && (
            <Button size="small" startIcon={<FitScreenIcon />} onClick={fitWholePhoto}>
              {translate('app.action.fit_whole_photo')}
            </Button>
          )}
        </Stack>
        {error && (
          <Typography variant="body2" color="error" role="alert">
            {translate('app.notification.profile_picture_crop_failed')}
          </Typography>
        )}
      </DialogContent>
      <DialogActions sx={{ flexWrap: 'wrap', gap: 1 }}>
        <Button onClick={onCancel} disabled={isSaving}>
          {translate('ra.action.cancel')}
        </Button>
        <Button onClick={() => onKeepOriginal(file!)} disabled={isSaving}>
          {translate('app.action.use_photo_as_is')}
        </Button>
        <Button variant="contained" onClick={apply} disabled={isSaving || !areaPixels}>
          {translate('app.action.use_this_crop')}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

export default ProfilePictureCropDialog;
