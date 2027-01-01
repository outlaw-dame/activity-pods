import type { AuthProvider } from 'react-admin';
import { authProvider } from '@semapps/auth-provider';
import dataProvider from './dataProvider';
import { forgetMainSession } from '../utils/identities';
import { PodDisabledError, saysPodDisabled } from '../utils/podDisabled';

// SemApps replaces every sign-in error with "wrong password", so note here when the Pod is disabled instead.
let podDisabled = false;
const watchedDataProvider = new Proxy(dataProvider, {
  get(target, key, receiver) {
    const value = Reflect.get(target, key, receiver);
    if (key !== 'fetch') return value;
    return async (...args: unknown[]) => {
      try {
        return await (value as (...params: unknown[]) => Promise<unknown>)(...args);
      } catch (error) {
        if (saysPodDisabled(error)) podDisabled = true;
        throw error;
      }
    };
  }
});

// SemApps' declarations mark checkUser and clientId as required, though both are optional (neither is used with
// the local auth type), and type getIdentity() as possibly returning undefined, which react-admin's AuthProvider
// type doesn't allow; react-admin handles an empty identity as no one signed in.
const provider: ReturnType<typeof authProvider> = authProvider({
  dataProvider: watchedDataProvider,
  authType: 'local',
  checkPermissions: true
} as Parameters<typeof authProvider>[0]);

const login: AuthProvider['login'] = async params => {
  podDisabled = false;
  try {
    const answer = await (provider as AuthProvider).login(params);
    forgetMainSession();
    return answer;
  } catch (error) {
    if (podDisabled) throw new PodDisabledError();
    throw error;
  }
};

const logout: AuthProvider['logout'] = async params => {
  forgetMainSession();
  return (provider as AuthProvider).logout(params);
};

export default { ...provider, login, logout } as typeof provider & AuthProvider;
