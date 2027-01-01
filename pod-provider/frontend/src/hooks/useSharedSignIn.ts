import { useEffect, useState } from 'react';
import { listIdentities } from '../utils/identities';

/** Whether the identity on screen has no email and password of its own: it opens with its main identity's. */
const useSharedSignIn = () => {
  const [shared, setShared] = useState(false);
  useEffect(() => {
    const token = localStorage.getItem('token');
    if (!token) return undefined;
    let shown = true;
    listIdentities(token)
      .then(own => shown && setShared(!own.main && !own.ownSignIn))
      // Without the list each Pod has its own.
      .catch(() => undefined);
    return () => {
      shown = false;
    };
  }, []);
  return shared;
};

export default useSharedSignIn;
