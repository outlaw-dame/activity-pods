import React from 'react';
import { Box } from '@mui/material';
import { colors, fonts } from '../config/tokens';
import type { ElementType, ReactNode } from 'react';
import type { SystemStyleObject } from '@mui/system';
import type { Theme } from '@mui/material/styles';

interface WordmarkProps {
  children?: ReactNode;
  size?: number;
  color?: string;
  sx?: SystemStyleObject<Theme>;
  component?: ElementType;
  to?: string;
}

const Wordmark = ({ children, size = 30, color = colors.dark, sx, ...rest }: WordmarkProps) => (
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
