import React from 'react';
import type { Ref } from 'react';
import { useTranslate } from 'react-admin';
import { Box, IconButton, Typography } from '@mui/material';
import { Link, useLocation } from 'react-router-dom';
import MenuIcon from '@mui/icons-material/Menu';
import SurfaceCard from './SurfaceCard';
import Wordmark from './Wordmark';
import { isProviderPath } from './Sidebar';
import useIsProvider from '../hooks/useIsProvider';
import { colors } from '../config/tokens';

const getSectionLabel = (pathname: string, isProvider: boolean) => {
  if (isProvider && isProviderPath(pathname)) return 'app.dashboard.title';
  if (pathname.startsWith('/network')) return 'app.dashboard.page_contacts';
  if (pathname.startsWith('/apps')) return 'app.dashboard.page_apps';
  if (pathname.startsWith('/data')) return 'app.dashboard.page_data';
  return 'app.page.settings';
};

interface AppBarProps {
  titleRef: Ref<HTMLDivElement>;
  actionsRef: Ref<HTMLDivElement>;
  onOpenMenu: () => void;
}

/**
 * Top bar. Pages fill the title and actions slots with <PageHeader>; the section name is shown for those which don't.
 */
const AppBar = ({ titleRef, actionsRef, onOpenMenu }: AppBarProps) => {
  const translate = useTranslate();
  const { pathname } = useLocation();
  const isProvider = useIsProvider();

  return (
    <SurfaceCard
      component="header"
      sx={{
        display: 'flex',
        flexWrap: { xs: 'wrap', md: 'nowrap' },
        alignItems: 'center',
        gap: { xs: 1, md: 2 },
        minHeight: 66,
        py: '14px'
      }}
    >
      <Box sx={{ width: { md: 244 }, flexShrink: 0, px: '4px', display: 'flex', alignItems: 'center' }}>
        <Wordmark component={Link} to="/network">
          dashboard.
        </Wordmark>
      </Box>
      <Box
        sx={{
          flex: 1,
          minWidth: 0,
          px: { xs: 0, md: 2 },
          order: { xs: 2, md: 0 },
          flexBasis: { xs: '100%', md: 0 }
        }}
      >
        <Box ref={titleRef} sx={{ '&:not(:empty) + *': { display: 'none' } }} />
        <Typography noWrap sx={{ fontSize: 20, fontWeight: 500, lineHeight: 1.6, color: colors.dark }}>
          {translate(getSectionLabel(pathname, isProvider))}
        </Typography>
      </Box>
      <Box
        ref={actionsRef}
        sx={{
          display: 'flex',
          alignItems: 'center',
          gap: 1,
          flexWrap: 'wrap',
          order: { xs: 3, md: 0 },
          flexBasis: { xs: '100%', md: 'auto' },
          '&:empty': { display: 'none' }
        }}
      />
      <IconButton
        onClick={onOpenMenu}
        aria-label={translate('app.dashboard.open_menu')}
        sx={{ display: { md: 'none' }, ml: 'auto', p: 1 }}
      >
        <MenuIcon />
      </IconButton>
    </SurfaceCard>
  );
};

export default AppBar;
