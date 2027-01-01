import React from 'react';
import { Admin, Resource, CustomRoutes, localStorageStore } from 'react-admin';
import type { ResourceProps } from 'react-admin';
import { BrowserRouter, Navigate, Route } from 'react-router-dom';
import { QueryClient } from 'react-query';
import { StyledEngineProvider } from '@mui/material/styles';

import authProvider from './config/authProvider';
import dataProvider from './config/dataProvider';
import i18nProvider from './config/i18nProvider';
import * as resources from './resources';

import Layout from './layout/Layout';
import { themes } from './config/theme';
import { useMode } from './config/colorMode';

import HomePage from './pages/HomePage';
import DataPage from './pages/DataPage/DataListPage';
import DataResourcePage from './pages/DataPage/DataShowPage';
import SettingsPage from './pages/SettingsPage/SettingsPage';
import SettingsOwnerDashboardPage from './pages/SettingsPage/SettingsOwnerDashboardPage';
import SettingsProviderDashboardPage from './pages/SettingsPage/SettingsProviderDashboardPage';
import AdvancedSettingsPage from './pages/SettingsPage/AdvancedSettingsPage';
import SettingsPasswordPage from './pages/SettingsPage/SettingsPasswordPage';
import SettingsEmailPage from './pages/SettingsPage/SettingsEmailPage';
import SettingsExportPage from './pages/SettingsPage/SettingsExportPage';
import SettingsDeletePage from './pages/SettingsPage/SettingsDeletePage';
import ProfileCreatePage from './pages/ProfileCreatePage/ProfileCreatePage';
import AuthorizePage from './pages/AuthorizePage/AuthorizePage';
import UserPage from './pages/UserPage';
import RedirectPage from './pages/RedirectPage';
import InvitePage from './pages/InvitePage/InvitePage';
import IntentPage from './pages/IntentPage/IntentPage';
import ApplicationsPage from './pages/ApplicationsPage/ApplicationsPage';
import LoginPage from './pages/LoginPage';
import MoveInPage from './pages/MoveInPage';
import NetworkPage from './pages/NetworkPage/NetworkPage';
import NetworkActorPage from './pages/NetworkPage/NetworkActorPage';
import NetworkRequestPage from './pages/NetworkPage/NetworkRequestPage';
import SettingsAppearancePage from './pages/SettingsPage/SettingsAppearancePage';
import SettingsLocalePage from './pages/SettingsPage/SettingsLocalePage';
import SettingsProfilesPage from './pages/SettingsPage/ProfilesPage/SettingsProfilesPage';
import CreateGroupPage from './pages/CreateGroupPage';
import GroupSettingsPage from './pages/SettingsPage/GroupSettingsPage';
import PublicProfilePage from './pages/SettingsPage/ProfilesPage/PublicProfilePage';
import PrivateProfilePage from './pages/SettingsPage/ProfilesPage/PrivateProfilePage';
import ModerationPage from './pages/SettingsPage/ModerationPage';
import ModerationListsPage from './pages/SettingsPage/ModerationListsPage';
import AccountMovePage from './pages/SettingsPage/AccountMovePage';
import IdentitiesPage from './pages/SettingsPage/IdentitiesPage';
import DomainPage from './pages/SettingsPage/DomainPage';
import IdentityPage from './pages/SettingsPage/IdentityPage';
import MastodonImportPage from './pages/SettingsPage/MastodonImportPage';
import AppPermissionsPage from './pages/SettingsPage/AppPermissionsPage';
import TrustSourcesPage from './pages/SettingsPage/TrustSourcesPage';
import MrfControlPage from './pages/SettingsPage/MrfControlPage';
import MrfTraceViewerPage from './pages/SettingsPage/MrfTraceViewerPage';
import ProviderAnnouncementsPage from './pages/SettingsPage/ProviderAnnouncementsPage';
import ProviderInvitationsPage from './pages/SettingsPage/ProviderInvitationsPage';
import ProviderPodsPage from './pages/SettingsPage/ProviderPodsPage';
import ProviderTakedownsPage from './pages/SettingsPage/ProviderTakedownsPage';
import ProviderAuditLogPage from './pages/SettingsPage/ProviderAuditLogPage';
import ProviderCrossProtocolModerationPage from './pages/SettingsPage/ProviderCrossProtocolModerationPage';
import ProviderSpamProtectionPage from './pages/SettingsPage/ProviderSpamProtectionPage';
import OwnerModerationPage from './pages/SettingsPage/OwnerModerationPage';
import OwnerStrikesPage from './pages/SettingsPage/OwnerStrikesPage';

/** The part of a resource definition read here: the props of its react-admin Resource. */
interface ResourceDefinition {
  config?: Omit<ResourceProps, 'name'>;
  [property: string]: unknown;
}
const resourceDefinitions: Record<string, ResourceDefinition> = resources;

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      // staleTime: 5 * 60 * 1000, // Considering data fresh for 5 minutes, might cause caching-related hard to find bugs..
      cacheTime: 30 * 60 * 1000, // Cache unused data for 30 minutes.
      retry: 3
    }
  }
});

const App = () => {
  const mode = useMode();
  return (
    <StyledEngineProvider injectFirst>
      <BrowserRouter>
        <Admin
          title={CONFIG.INSTANCE_NAME}
          authProvider={authProvider}
          dataProvider={dataProvider}
          i18nProvider={i18nProvider}
          loginPage={LoginPage}
          layout={Layout}
          theme={themes[mode]}
          store={localStorageStore()}
          queryClient={queryClient}
          disableTelemetry
        >
          {Object.entries(resourceDefinitions).map(([key, resource]) => (
            <Resource key={key} name={key} {...resource.config} />
          ))}
          <CustomRoutes noLayout>
            <Route path="/" element={<HomePage />} />
            <Route path="/u/:id" element={<UserPage />} />
            <Route path="/r" element={<RedirectPage />} />
            <Route path="/reset-password" element={<Navigate to="/login?reset_password=1" replace />} />
            <Route path="/move-in" element={<MoveInPage />} />
            <Route path="/initialize" element={<ProfileCreatePage />} />
            <Route path="/authorize" element={<AuthorizePage />} />
            <Route path="/invite/:capability" element={<InvitePage />} />
            <Route path="/i/:intentType" element={<IntentPage />} />
            <Route path="/groups">
              <Route path="create" element={<CreateGroupPage />} />
            </Route>
          </CustomRoutes>
          <CustomRoutes>
            <Route path="/Profile" element={<Navigate to="/settings/profiles" replace />} />
            <Route path="/profile" element={<Navigate to="/settings/profiles" replace />} />
            <Route path="/network">
              <Route index element={<NetworkPage />} />
              <Route path="request" element={<NetworkRequestPage />} />
              <Route path=":webfingerId" element={<NetworkActorPage />} />
            </Route>
            <Route path="/apps" element={<ApplicationsPage />} />
            <Route path="/data">
              <Route index element={<DataPage />} />
              <Route path=":resourceUri" element={<DataResourcePage />} />
            </Route>
            <Route path="/settings">
              <Route index element={<SettingsPage />} />
              <Route path="owner" element={<SettingsOwnerDashboardPage />} />
              <Route path="provider" element={<SettingsProviderDashboardPage />} />
              <Route path="profiles">
                <Route index element={<SettingsProfilesPage />} />
                <Route path="public" element={<PublicProfilePage />} />
                <Route path="private" element={<PrivateProfilePage />} />
              </Route>
              <Route path="email" element={<SettingsEmailPage />} />
              <Route path="password" element={<SettingsPasswordPage />} />
              <Route path="appearance" element={<SettingsAppearancePage />} />
              <Route path="locale" element={<SettingsLocalePage />} />
              <Route path="advanced" element={<AdvancedSettingsPage />} />
              <Route path="export" element={<SettingsExportPage />} />
              <Route path="delete" element={<SettingsDeletePage />} />
              <Route path="move" element={<AccountMovePage />} />
              <Route path="domain" element={<DomainPage />} />
              <Route path="identities" element={<IdentitiesPage />} />
              <Route path="identity" element={<IdentityPage />} />
              <Route path="import" element={<MastodonImportPage />} />
              <Route path="moderation" element={<ModerationListsPage />} />
              <Route path="moderation/reports" element={<OwnerModerationPage />} />
              <Route path="moderation/strikes" element={<OwnerStrikesPage />} />
              <Route path="moderation/rules" element={<ModerationPage />} />
              <Route path="apps" element={<AppPermissionsPage />} />
              <Route path="trust-sources" element={<TrustSourcesPage />} />
              <Route path="mrf" element={<MrfControlPage />} />
              <Route path="mrf/:moduleId" element={<MrfControlPage />} />
              <Route path="mrf/traces" element={<MrfTraceViewerPage />} />
              <Route path="mrf/traces/:traceId" element={<MrfTraceViewerPage />} />
              <Route path="provider/announcements" element={<ProviderAnnouncementsPage />} />
              <Route path="provider/invitations" element={<ProviderInvitationsPage />} />
              <Route path="provider/pods" element={<ProviderPodsPage />} />
              <Route path="provider/audit-log" element={<ProviderAuditLogPage />} />
              <Route path="provider/moderation" element={<ProviderCrossProtocolModerationPage />} />
              <Route path="provider/takedowns" element={<ProviderTakedownsPage />} />
              <Route path="provider/spam" element={<ProviderSpamProtectionPage />} />
            </Route>
            <Route path="/group/:groupId">
              <Route path="settings">
                <Route index element={<GroupSettingsPage />} />
                <Route path="profile" element={<PublicProfilePage />} />
                <Route path="export" element={<SettingsExportPage />} />
                <Route path="delete" element={<SettingsDeletePage />} />
              </Route>
            </Route>
            <Route path="*" element={<Navigate to="/network" replace />} />
          </CustomRoutes>
        </Admin>
      </BrowserRouter>
    </StyledEngineProvider>
  );
};

export default App;
