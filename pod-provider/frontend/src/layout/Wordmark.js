import React from 'react';
import { Box } from '@mui/material';
import { colors, fonts } from '../config/tokens';

const Wordmark = ({ children, size = 30, color = colors.dark, sx, ...rest }) => (
  <Box
    component="span"
    sx={{
      fontFamily: fonts.wordmark,
      fontWeight: 700,
      fontSize: size,
      lineHeight: 1,
      color,
      textDecoration: 'none',
      whiteSpace: 'nowrap',
      '&:hover': { color },
      ...sx
    }}
    {...rest}
  >
    {children}
  </Box>
);

export default Wordmark;
