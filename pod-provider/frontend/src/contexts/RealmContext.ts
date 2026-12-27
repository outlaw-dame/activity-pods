import { createContext } from 'react';
import type { UserIdentity } from 'react-admin';

/**
 * The realm the app currently shows: the logged-in user, or a group (under /group/...).
 * The user's identity and the group's data share the UserIdentity shape (id, fullName, avatar, webIdData, ...).
 */
export interface RealmContextValue {
  isGroup: boolean;
  isLoading: boolean;
  data: UserIdentity | undefined;
  /** Undefined while react-admin is still loading the user's identity. */
  refetch: (() => Promise<unknown>) | undefined;
}

// No default value: the context is only read below RealmContextProvider.
const GroupContext = createContext<RealmContextValue | undefined>(undefined);

export default GroupContext;
