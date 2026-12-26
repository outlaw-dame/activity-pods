import type { AuthProvider } from 'react-admin';
import { authProvider } from '@semapps/auth-provider';
import dataProvider from './dataProvider';

// SemApps' declarations mark checkUser and clientId as required, though both are optional (neither is used with
// the local auth type), and type getIdentity() as possibly returning undefined, which react-admin's AuthProvider
// type doesn't allow; react-admin handles an empty identity as no one signed in.
const provider: ReturnType<typeof authProvider> = authProvider({
  dataProvider,
  authType: 'local',
  checkPermissions: true
} as Parameters<typeof authProvider>[0]);

export default provider as typeof provider & AuthProvider;
