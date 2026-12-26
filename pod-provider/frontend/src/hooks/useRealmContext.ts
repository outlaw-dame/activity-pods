import { useContext } from 'react';
import RealmContext from '../contexts/RealmContext';
import type { RealmContextValue } from '../contexts/RealmContext';

const useRealmContext = (): RealmContextValue => {
  // Only used below RealmContextProvider, which always sets a value (callers destructure it).
  return useContext(RealmContext)!;
};

export default useRealmContext;
