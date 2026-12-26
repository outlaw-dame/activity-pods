import React, { useEffect, useMemo, useState } from 'react';
import { Helmet } from 'react-helmet';
import { useLocation } from 'react-router-dom';
import { Box, Drawer, useMediaQuery } from '@mui/material';
import ScrollToTop from './ScrollToTop';
import AppBar from './AppBar';
import BottomBar from './BottomBar';
import Sidebar from './Sidebar';
import { PageHeaderContext } from './PageHeader';
import BackgroundChecks from '../common/BackgroundCheck';
import SyncUserLocale from '../common/SyncUserLocale';
import GroupContextProvider from '../common/RealmContextProvider';
import SkipLink from './SkipLink';
import { colors } from '../config/tokens';
import type { CoreLayoutProps } from 'react-admin';
import type { Theme } from '@mui/material/styles';

const Layout = (props: CoreLayoutProps) => {
  const { children, title } = props;
  const isMobile = useMediaQuery((theme: Theme) => theme.breakpoints.down('md'), { noSsr: true });
  const { key: locationKey } = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);
  const [titleSlot, setTitleSlot] = useState<HTMLDivElement | null>(null);
  const [actionsSlot, setActionsSlot] = useState<HTMLDivElement | null>(null);
  const slots = useMemo(() => ({ title: titleSlot, actions: actionsSlot }), [titleSlot, actionsSlot]);

  // The key also changes when the link of the current page is followed.
  useEffect(() => setMenuOpen(false), [locationKey, isMobile]);

  return (
    <BackgroundChecks>
      <GroupContextProvider>
        <SyncUserLocale />
        <Helmet>
          <title>{title}</title>
        </Helmet>
        <ScrollToTop />
        <SkipLink />
        <Box
          sx={{
            maxWidth: 1121,
            mx: 'auto',
            px: 2,
            pt: { xs: 2, md: '47px' },
            pb: 8,
            display: 'flex',
            flexDirection: 'column',
            gap: 2
          }}
        >
          <AppBar titleRef={setTitleSlot} actionsRef={setActionsSlot} onOpenMenu={() => setMenuOpen(true)} />
          <Box sx={{ display: 'flex', alignItems: 'flex-start', gap: 2 }}>
            {!isMobile && (
              <Box sx={{ width: 260, flexShrink: 0 }}>
                <Sidebar />
              </Box>
            )}
            <Box component="main" id="main" sx={{ flex: 1, minWidth: 0 }}>
              <PageHeaderContext.Provider value={slots}>{children}</PageHeaderContext.Provider>
            </Box>
          </Box>
        </Box>
        {isMobile && (
          <>
            <Drawer
              anchor="right"
              open={menuOpen}
              onClose={() => setMenuOpen(false)}
              PaperProps={{ sx: { width: 292, maxWidth: '90vw', p: 2, backgroundColor: colors.page } }}
            >
              <Sidebar />
            </Drawer>
            <BottomBar />
          </>
        )}
      </GroupContextProvider>
    </BackgroundChecks>
  );
};

export default Layout;
