import React from 'react';
import { Box } from '@mui/material';
import { surfaceSx } from '../config/tokens';

const SurfaceCard = ({ children, sx, ...rest }) => (
  <Box sx={{ ...surfaceSx, p: 2, overflow: 'hidden', ...sx }} {...rest}>
    {children}
  </Box>
);

export default SurfaceCard;
