import React from 'react';
import type { ElementType } from 'react';
import { Box } from '@mui/material';
import type { BoxProps } from '@mui/material';
import type { SystemStyleObject } from '@mui/system';
import type { Theme } from '@mui/material/styles';
import { surfaceSx } from '../config/tokens';

interface SurfaceCardProps extends Omit<BoxProps, 'sx'> {
  component?: ElementType;
  /** For a card that is a link (component={Link}). */
  to?: string;
  sx?: SystemStyleObject<Theme>;
}

const SurfaceCard = ({ children, sx, ...rest }: SurfaceCardProps) => (
  <Box sx={{ ...surfaceSx, p: 2, overflow: 'hidden', ...sx }} {...rest}>
    {children}
  </Box>
);

export default SurfaceCard;
