import { useEffect, useState } from 'react';
import { useGetIdentity } from 'react-admin';
import { readIdentities } from '../utils/identities';
import type { Identities } from '../utils/identities';

/** The identities of whoever is signed in; null until they are known, and where each Pod has its own sign-in. */
const useIdentities = (): Identities | null => {
  const { data: identity } = useGetIdentity();
  const [identities, setIdentities] = useState<Identities | null>(null);
  const id = identity?.id;
  useEffect(() => {
    if (!id) return undefined;
    let shown = true;
    readIdentities().then(found => shown && setIdentities(found));
    return () => {
      shown = false;
    };
  }, [id]);
  return identities;
};

export default useIdentities;
