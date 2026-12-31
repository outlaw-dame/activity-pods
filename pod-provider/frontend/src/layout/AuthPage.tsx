/** The page around the forms before sign-in (sign-up, log-in, moving an account in), and their shared styles. */
import type { ReactNode } from 'react';
import { useTranslate } from 'react-admin';
import { Link } from 'react-router-dom';
import { Box } from '@mui/material';
import Header from '../common/Header';
import { colors, fieldSx } from '../config/tokens';
import { FooterCard } from './Sidebar';
import Wordmark from './Wordmark';

interface PageShellProps {
  children?: ReactNode;
  titleKey: string;
}

export const PageShell = ({ children, titleKey }: PageShellProps) => {
  const translate = useTranslate();
  return (
    <>
      <Header title={titleKey} />
      <Box
        component="main"
        sx={{
          minHeight: '100vh',
          boxSizing: 'border-box',
          backgroundColor: colors.page,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          px: 2,
          pt: { xs: 8, sm: '172px' },
          pb: 4
        }}
      >
        <Wordmark component={Link} to="/" sx={{ mb: '32px' }}>
          {translate('app.login.welcome')}
        </Wordmark>
        <Box sx={{ width: '100%', maxWidth: 357, display: 'flex', flexDirection: 'column', gap: 1 }}>
          {children}
          <FooterCard />
        </Box>
      </Box>
    </>
  );
};

export const titleSx = { fontSize: 20, fontWeight: 500, lineHeight: 1.2 };

export const subtitleSx = { fontSize: 14, lineHeight: 1.4, color: colors.muted, mb: 3 };

export const labelSx = { fontSize: 14, color: colors.muted, px: '4px', mb: '4px' };

export const centeredButtonSx = { display: 'flex', mx: 'auto', mb: 1 };

export const linkStyle = { color: colors.dark, fontSize: 14, fontWeight: 500, textDecoration: 'none' };

export const mutedLinkStyle = { color: colors.muted, fontSize: 14 };

export const errorFieldSx = {
  ...fieldSx,
  '& .MuiOutlinedInput-root': {
    ...fieldSx['& .MuiOutlinedInput-root'],
    backgroundColor: colors.danger10,
    '& fieldset': { borderColor: colors.danger }
  }
};

export const validFieldSx = {
  ...fieldSx,
  '& .MuiOutlinedInput-root': {
    ...fieldSx['& .MuiOutlinedInput-root'],
    '& fieldset': { borderColor: colors.success }
  }
};
