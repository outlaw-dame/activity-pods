import React, { useEffect, useState } from 'react';
import { useGetIdentity, useLogout, useNotify, useTranslate } from 'react-admin';
import { Link, useLocation } from 'react-router-dom';
import { Avatar, Box, ButtonBase, Collapse, ListItemIcon, Menu, MenuItem, Typography } from '@mui/material';
import PeopleAltIcon from '@mui/icons-material/PeopleAlt';
import AppsIcon from '@mui/icons-material/Apps';
import StorageIcon from '@mui/icons-material/Storage';
import DashboardIcon from '@mui/icons-material/Dashboard';
import SettingsIcon from '@mui/icons-material/Settings';
import InsightsIcon from '@mui/icons-material/Insights';
import DnsIcon from '@mui/icons-material/Dns';
import HubIcon from '@mui/icons-material/Hub';
import ReportProblemIcon from '@mui/icons-material/ReportProblem';
import GavelIcon from '@mui/icons-material/Gavel';
import FactCheckIcon from '@mui/icons-material/FactCheck';
import LogoutIcon from '@mui/icons-material/Logout';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import UnfoldMoreIcon from '@mui/icons-material/UnfoldMore';
import GroupAddIcon from '@mui/icons-material/GroupAdd';
import SwitchAccountIcon from '@mui/icons-material/SwitchAccount';
import SurfaceCard from './SurfaceCard';
import Wordmark from './Wordmark';
import ShareContactCard from '../common/cards/ShareContactCard';
import useIsProvider from '../hooks/useIsProvider';
import useIdentities from '../hooks/useIdentities';
import useOwnedGroups from '../hooks/useOwnedGroups';
import useRealmContext from '../hooks/useRealmContext';
import { switchTo } from '../utils/identities';
import { colors, radii } from '../config/tokens';
import type { SvgIconComponent } from '@mui/icons-material';
import type { SystemStyleObject } from '@mui/system';
import type { Theme } from '@mui/material/styles';

const PROVIDER_ITEMS = [
  { label: 'app.dashboard.overview', to: '/settings/provider', icon: InsightsIcon, exact: true },
  { label: 'app.dashboard.pods', to: '/settings/provider/pods', icon: DnsIcon },
  { label: 'app.dashboard.federation_control', to: '/settings/mrf', icon: HubIcon },
  { label: 'app.dashboard.global_incidents', to: '/settings/provider/moderation', icon: ReportProblemIcon },
  { label: 'app.dashboard.takedowns', to: '/settings/provider/takedowns', icon: GavelIcon },
  { label: 'app.dashboard.audit', to: '/settings/provider/audit-log', icon: FactCheckIcon }
];

const isUnder = (pathname: string, path: string) => pathname === path || pathname.startsWith(`${path}/`);

export const isProviderPath = (pathname: string) =>
  ['/settings/provider', '/settings/mrf', '/settings/trust-sources'].some(path => isUnder(pathname, path));

const itemSx = (active: boolean): SystemStyleObject<Theme> => ({
  display: 'flex',
  width: '100%',
  alignItems: 'center',
  justifyContent: 'flex-start',
  gap: '4px',
  p: '7px',
  border: '1px solid',
  borderColor: active ? colors.buttonBorder : 'transparent',
  borderRadius: radii.control,
  color: active ? colors.dark : colors.text,
  fontFamily: 'inherit',
  fontSize: 13,
  fontWeight: 500,
  lineHeight: '18px',
  textAlign: 'left',
  textDecoration: 'none',
  '& svg': { fontSize: 18 },
  '&:hover': { backgroundColor: colors.dark5, color: colors.dark },
  '&.Mui-focusVisible': { outline: '2px solid', outlineColor: 'primary.main' }
});

interface NavItemProps {
  icon: SvgIconComponent;
  label: string;
  to: string;
  active: boolean;
}

const NavItem = ({ icon: Icon, label, to, active }: NavItemProps) => {
  const translate = useTranslate();
  return (
    <ButtonBase component={Link} to={to} sx={itemSx(active)} aria-current={active ? 'page' : undefined}>
      <Icon />
      {translate(label)}
    </ButtonBase>
  );
};

const ProviderNav = ({ pathname }: { pathname: string }) => {
  const translate = useTranslate();
  const active = isProviderPath(pathname);
  const [open, setOpen] = useState(active);

  useEffect(() => {
    if (active) setOpen(true);
  }, [active]);

  return (
    <Box>
      <ButtonBase sx={itemSx(false)} onClick={() => setOpen(!open)} aria-expanded={open} aria-controls="provider-nav">
        <DashboardIcon />
        <Box component="span" sx={{ flex: 1 }}>
          {translate('app.dashboard.title')}
        </Box>
        <ExpandMoreIcon sx={{ transition: 'transform 0.15s', transform: open ? 'rotate(180deg)' : 'none' }} />
      </ButtonBase>
      <Collapse in={open} id="provider-nav">
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: '4px', pl: 2, pt: '4px' }}>
          {PROVIDER_ITEMS.map(({ exact, ...item }) => (
            <NavItem key={item.to} {...item} active={exact ? pathname === item.to : isUnder(pathname, item.to)} />
          ))}
        </Box>
      </Collapse>
    </Box>
  );
};

const AccountRow = () => {
  const translate = useTranslate();
  const logout = useLogout();
  const { data: identity } = useGetIdentity();
  const { data, isGroup } = useRealmContext();
  const groups = useOwnedGroups();
  const identities = useIdentities();
  const notify = useNotify();
  const [anchorEl, setAnchorEl] = useState<HTMLElement | null>(null);
  const close = () => setAnchorEl(null);

  if (!identity?.id) return null;

  const others = identities?.main ? identities.identities.filter(one => one.webId !== identity.id) : [];
  const canAdd = Boolean(identities?.main && identities.most > identities.identities.length);
  const canSwitch = groups.length > 0 || others.length > 0 || canAdd || CONFIG.ENABLE_GROUPS || isGroup;
  const handle = (isGroup ? data?.webfingerId : String(identity.id).split('/').pop()) || '';
  const shortHandle = `@${handle.replace(/^@/, '').split('@')[0]}`;

  const account = (
    <>
      <Avatar src={data?.avatar} alt="" sx={{ width: 32, height: 32, fontSize: 14 }}>
        {data?.fullName?.toUpperCase()[0]}
      </Avatar>
      <Box sx={{ flex: 1, minWidth: 0, textAlign: 'left' }}>
        <Typography noWrap sx={{ fontSize: 15, fontWeight: 500, lineHeight: 1.2, color: colors.dark }}>
          {data?.fullName}
        </Typography>
        <Typography noWrap sx={{ fontSize: 13, lineHeight: 1.2, color: colors.muted }}>
          {shortHandle}
        </Typography>
      </Box>
      {canSwitch && <UnfoldMoreIcon sx={{ fontSize: 18, color: colors.text }} />}
    </>
  );
  const accountSx = { display: 'flex', alignItems: 'center', gap: 1, flex: 1, minWidth: 0 };

  return (
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
      {canSwitch ? (
        <ButtonBase
          sx={{ ...accountSx, borderRadius: radii.control }}
          onClick={e => setAnchorEl(e.currentTarget)}
          aria-haspopup="menu"
          aria-label={`${translate('app.dashboard.switch_account')}: ${data?.fullName || ''}`}
        >
          {account}
        </ButtonBase>
      ) : (
        <Box sx={accountSx}>{account}</Box>
      )}
      <ButtonBase
        onClick={() => logout()}
        aria-label={translate('ra.auth.logout')}
        title={translate('ra.auth.logout')}
        sx={{
          p: 1,
          color: colors.dangerText,
          backgroundColor: colors.danger10,
          border: `1px solid ${colors.dangerBorder}`,
          borderRadius: radii.control
        }}
      >
        <LogoutIcon sx={{ fontSize: 18 }} />
      </ButtonBase>
      <Menu anchorEl={anchorEl} open={Boolean(anchorEl)} onClose={close}>
        <MenuItem component={Link} to="/network" onClick={close}>
          <ListItemIcon>
            <Avatar src={identity.avatar} alt="" sx={{ width: 24, height: 24 }} />
          </ListItemIcon>
          {identity.fullName}
        </MenuItem>
        {others.map(other => (
          <MenuItem
            key={other.webId}
            onClick={() => {
              close();
              switchTo(other).catch(() => notify('app.identities.refused.failed', { type: 'error' }));
            }}
          >
            <ListItemIcon>
              <Avatar sx={{ width: 24, height: 24, fontSize: 12 }}>{other.username[0]?.toUpperCase()}</Avatar>
            </ListItemIcon>
            @{other.username}
          </MenuItem>
        ))}
        {groups.map(group => (
          <MenuItem
            key={group.id}
            component={Link}
            to={`/group/@${group['foaf:nick']}@${new URL(String(group.id)).host}/settings`}
            onClick={close}
          >
            <ListItemIcon>
              <Avatar src={group['foaf:depiction']} alt="" sx={{ width: 24, height: 24 }}>
                <PeopleAltIcon sx={{ fontSize: 16 }} />
              </Avatar>
            </ListItemIcon>
            {group['foaf:name']}
          </MenuItem>
        ))}
        {(others.length > 0 || canAdd) && (
          <MenuItem component={Link} to="/settings/identities" onClick={close}>
            <ListItemIcon>
              <SwitchAccountIcon />
            </ListItemIcon>
            {translate('app.setting.identities')}
          </MenuItem>
        )}
        {CONFIG.ENABLE_GROUPS && (
          <MenuItem component={Link} to="/groups/create" onClick={close}>
            <ListItemIcon>
              <GroupAddIcon />
            </ListItemIcon>
            {translate('app.action.create_group')}
          </MenuItem>
        )}
      </Menu>
    </Box>
  );
};

export const FooterCard = ({ sx }: { sx?: SystemStyleObject<Theme> }) => (
  <SurfaceCard component="footer" sx={{ display: 'flex', alignItems: 'baseline', gap: 1, ...sx }}>
    <Typography sx={{ fontSize: 14, color: colors.muted }}>©{new Date().getFullYear()}</Typography>
    <Wordmark size={22} color={colors.dark50} sx={{ letterSpacing: '-0.03em' }}>
      memory.
    </Wordmark>
  </SurfaceCard>
);

const Sidebar = () => {
  const translate = useTranslate();
  const { pathname } = useLocation();
  const { data: identity } = useGetIdentity();
  const { isGroup, data } = useRealmContext();
  const isProvider = useIsProvider();

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
      <SurfaceCard sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
        <AccountRow />
        <Box
          component="nav"
          aria-label={translate('app.dashboard.navigation')}
          sx={{ display: 'flex', flexDirection: 'column', gap: '4px' }}
        >
          {isGroup ? (
            <NavItem
              label="app.page.settings"
              to={`/group/${data?.webfingerId || pathname.split('/')[2]}/settings`}
              icon={SettingsIcon}
              active
            />
          ) : (
            <>
              <NavItem
                label="app.dashboard.page_contacts"
                to="/network"
                icon={PeopleAltIcon}
                active={isUnder(pathname, '/network') || isUnder(pathname, '/Tag')}
              />
              <NavItem label="app.dashboard.page_apps" to="/apps" icon={AppsIcon} active={isUnder(pathname, '/apps')} />
              <NavItem
                label="app.dashboard.page_data"
                to="/data"
                icon={StorageIcon}
                active={isUnder(pathname, '/data')}
              />
              {isProvider && <ProviderNav pathname={pathname} />}
              <NavItem
                label="app.page.settings"
                to="/settings"
                icon={SettingsIcon}
                active={
                  (isUnder(pathname, '/settings') && !(isProvider && isProviderPath(pathname))) ||
                  isUnder(pathname, '/Location') ||
                  isUnder(pathname, '/Profile')
                }
              />
            </>
          )}
        </Box>
      </SurfaceCard>
      {identity?.id && !isGroup && <ShareContactCard />}
      <FooterCard />
    </Box>
  );
};

export default Sidebar;
