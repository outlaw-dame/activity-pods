import React, { useEffect, useState } from 'react';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import { useTranslate, useGetList, useAuthProvider, useNotify, useLocaleState } from 'react-admin';
import { Box, Typography, List } from '@mui/material';
import { CopyToClipboard } from 'react-copy-to-clipboard';
import { useNavigate } from 'react-router-dom';
import EmailIcon from '@mui/icons-material/Email';
import PersonIcon from '@mui/icons-material/Person';
import PlaceIcon from '@mui/icons-material/Place';
import LockIcon from '@mui/icons-material/Lock';
import GavelIcon from '@mui/icons-material/Gavel';
import LinkIcon from '@mui/icons-material/Link';
import TuneIcon from '@mui/icons-material/Tune';
import ContrastIcon from '@mui/icons-material/Contrast';
import TranslateIcon from '@mui/icons-material/Translate';
import ArrowForwardIosIcon from '@mui/icons-material/ArrowForwardIos';
import AlternateEmailIcon from '@mui/icons-material/AlternateEmail';
import SwitchAccountIcon from '@mui/icons-material/SwitchAccount';
import AppsIcon from '@mui/icons-material/Apps';
import FileCopyIcon from '@mui/icons-material/FileCopy';
import ViewListIcon from '@mui/icons-material/ViewList';
import SwapHorizIcon from '@mui/icons-material/SwapHoriz';
import FileUploadIcon from '@mui/icons-material/FileUpload';
import VpnKeyIcon from '@mui/icons-material/VpnKey';
import Header from '../../common/Header';
import useContactLink from '../../hooks/useContactLink';
import SettingsItem from './SettingsItem';
import { useColorChoice } from '../../config/colorMode';
import { availableLocales } from '../../config/i18nProvider';

const SettingsOwnerDashboardPage = () => {
  useCheckAuthenticated(undefined);
  const translate = useTranslate();
  const authProvider = useAuthProvider();
  const navigate = useNavigate();
  const [locale] = useLocaleState();
  const colorChoice = useColorChoice();
  const notify = useNotify();
  const [accountSettings, setAccountSettings] = useState<{ email?: string }>({});

  const { data } = useGetList('Location');
  const { contactLink, status: contactLinkStatus } = useContactLink();
  const loadedContactLink = contactLinkStatus === 'loaded' && contactLink ? contactLink : undefined;

  useEffect(() => {
    authProvider.getAccountSettings().then((res: { email?: string }) => setAccountSettings(res));
  }, [setAccountSettings, authProvider]);

  return (
    <>
      <Header title="app.titles.settings" />
      <Typography variant="h2" component="h1" noWrap sx={{ mt: 2 }}>
        {translate('app.owner_dashboard.title')}
      </Typography>
      <Typography variant="body2" sx={{ mt: 1, mb: 2 }}>
        {translate('app.owner_dashboard.description')}
      </Typography>
      <Box>
        <List>
          <Typography variant="overline" color="text.secondary" sx={{ pl: 2, pt: 1 }}>
            {translate('app.owner_dashboard.account')}
          </Typography>
          <SettingsItem
            onClick={() => navigate('/settings/profiles')}
            icon={<PersonIcon />}
            label="app.setting.profiles"
            value={translate('app.setting.profile', { smart_count: 2 })}
            actionIcon={<ArrowForwardIosIcon />}
          />
          <SettingsItem
            onClick={() => navigate('/Location')}
            icon={<PlaceIcon />}
            label="app.setting.addresses"
            value={translate('app.setting.address', { smart_count: data ? data.length : 0 })}
          />
          <SettingsItem
            onClick={() => navigate('/settings/email')}
            icon={<EmailIcon />}
            label="app.setting.email"
            value={accountSettings.email}
          />
          <SettingsItem
            onClick={() => navigate('/settings/password')}
            icon={<LockIcon />}
            label="app.setting.password"
            value="***************"
          />
          <SettingsItem
            onClick={() => navigate('/settings/locale')}
            icon={<TranslateIcon />}
            label="app.setting.locale"
            value={availableLocales.find(l => l.locale === locale)?.name}
          />
          <SettingsItem
            onClick={() => navigate('/settings/appearance')}
            icon={<ContrastIcon />}
            label="app.setting.appearance"
            value={translate(`app.setting.appearance_${colorChoice}`)}
          />
          <SettingsItem
            onClick={() => navigate('/settings/identities')}
            icon={<SwitchAccountIcon />}
            label="app.setting.identities"
            value={translate('app.setting.identities_description')}
            actionIcon={<ArrowForwardIosIcon />}
          />
          <SettingsItem
            onClick={() => navigate('/settings/domain')}
            icon={<AlternateEmailIcon />}
            label="app.setting.own_domain"
            value={translate('app.setting.own_domain_description')}
            actionIcon={<ArrowForwardIosIcon />}
          />
          <SettingsItem
            onClick={() => navigate('/settings/identity')}
            icon={<VpnKeyIcon />}
            label="app.setting.atproto_identity"
            value={translate('app.setting.atproto_identity_description')}
            actionIcon={<ArrowForwardIosIcon />}
          />
          <SettingsItem
            onClick={() => navigate('/settings/move')}
            icon={<SwapHorizIcon />}
            label="app.setting.move_account_here"
            value={translate('app.setting.move_account_here_description')}
            actionIcon={<ArrowForwardIosIcon />}
          />
          <SettingsItem
            onClick={() => navigate('/settings/import')}
            icon={<FileUploadIcon />}
            label="app.setting.mastodon_import"
            value={translate('app.setting.mastodon_import_description')}
            actionIcon={<ArrowForwardIosIcon />}
          />
          {/* Until the link has loaded there is nothing to copy, so the item copies nothing and keeps the clipboard. */}
          {loadedContactLink ? (
            <CopyToClipboard text={loadedContactLink}>
              <SettingsItem
                onClick={() => notify('app.notification.contact_link_copied', { type: 'success' })}
                icon={<LinkIcon />}
                label="app.card.share_contact"
                value={loadedContactLink}
                actionIcon={<FileCopyIcon />}
              />
            </CopyToClipboard>
          ) : (
            <SettingsItem
              onClick={() => undefined}
              icon={<LinkIcon />}
              label="app.card.share_contact"
              value={translate(
                contactLinkStatus === 'loading'
                  ? 'app.message.loading_invite_link'
                  : 'app.message.loading_invite_link_failed'
              )}
              actionIcon={<FileCopyIcon />}
            />
          )}

          <Typography variant="overline" color="text.secondary" sx={{ pl: 2, pt: 1 }}>
            {translate('app.owner_dashboard.moderation')}
          </Typography>
          <SettingsItem
            onClick={() => navigate('/settings/moderation')}
            icon={<ViewListIcon />}
            label="app.owner_dashboard.lists"
            value={translate('app.owner_dashboard.lists_help')}
            actionIcon={<ArrowForwardIosIcon />}
          />
          <SettingsItem
            onClick={() => navigate('/settings/moderation/reports')}
            icon={<GavelIcon />}
            label="app.owner_dashboard.reports"
            value={translate('app.owner_dashboard.reports_help')}
            actionIcon={<ArrowForwardIosIcon />}
          />
          <SettingsItem
            onClick={() => navigate('/settings/moderation/strikes')}
            icon={<GavelIcon />}
            label="app.strike.title"
            value={translate('app.strike.description')}
            actionIcon={<ArrowForwardIosIcon />}
          />
          <SettingsItem
            onClick={() => navigate('/settings/moderation/rules')}
            icon={<GavelIcon />}
            label="app.owner_dashboard.rules"
            value={translate('app.owner_dashboard.rules_help')}
            actionIcon={<ArrowForwardIosIcon />}
          />
          <SettingsItem
            onClick={() => navigate('/settings/apps')}
            icon={<AppsIcon />}
            label="app.setting.app_permissions"
            actionIcon={<ArrowForwardIosIcon />}
          />
          <SettingsItem
            onClick={() => navigate('/settings/advanced')}
            icon={<TuneIcon />}
            label="app.page.settings_advanced"
            actionIcon={<ArrowForwardIosIcon />}
          />
        </List>
      </Box>
    </>
  );
};

export default SettingsOwnerDashboardPage;
