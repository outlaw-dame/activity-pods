import React from 'react';
import { useTranslate } from 'react-admin';
import { Typography, Box, CircularProgress } from '@mui/material';
import { colors } from '../config/tokens';

const ProgressMessage = ({ message }: { message: string }) => {
  const translate = useTranslate();
  return (
    <Box
      display="flex"
      flexDirection="column"
      alignItems="center"
      justifyContent="center"
      sx={{
        minHeight: '100vh',
        px: 2,
        background: colors.backdrop
      }}
    >
      <CircularProgress size={88} thickness={4.8} sx={{ mb: 3, color: 'primary.main' }} />
      <Typography align="center" sx={{ fontSize: 16, fontWeight: 600, color: colors.dark }}>
        {translate(message)}
      </Typography>
    </Box>
  );
};

export default ProgressMessage;
