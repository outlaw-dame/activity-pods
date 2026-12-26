import React from 'react';
import { Box } from '@mui/material';
import { surfaceSx } from '../config/tokens';
import type { ElementType } from 'react';
import type { BoxProps } from '@mui/material';
import type { SystemStyleObject } from '@mui/system';
import type { Theme } from '@mui/material/styles';

/** The props of Box, with those of the element or component it renders as. */
export interface SurfaceCardProps extends Omit<BoxProps, 'sx'> {
  sx?: SystemStyleObject<Theme>;
  component?: ElementType;
  to?: string;
}

const SurfaceCard = ({ children, sx, ...rest }: SurfaceCardProps) => (
  <Box sx={{ ...surfaceSx, p: 2, overflow: 'hidden', ...sx }} {...rest}>
    {children}
  </Box>
);

export default SurfaceCard;
