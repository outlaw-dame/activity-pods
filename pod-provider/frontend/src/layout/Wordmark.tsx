import React from 'react';
import type { ElementType, ReactNode } from 'react';
import { Box } from '@mui/material';
import type { SystemStyleObject } from '@mui/system';
import type { Theme } from '@mui/material/styles';
import { colors, fonts } from '../config/tokens';

interface WordmarkProps {
  children?: ReactNode;
  size?: number;
  color?: string;
  component?: ElementType;
  /** For a wordmark that is a link (component={Link}). */
  to?: string;
  sx?: SystemStyleObject<Theme>;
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
