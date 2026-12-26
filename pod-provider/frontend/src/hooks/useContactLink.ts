import { useState, useEffect } from 'react';
import { useDataProvider, useGetIdentity, useGetList } from 'react-admin';
import { createContactCapability } from '../utils';
import { findInviteCredential } from '../utils/inviteCredential';
import { SemanticDataProvider } from '@semapps/semantic-data-provider';
import { useQueryClient } from 'react-query';

const inviteLinkFromCapUri = (capUri: string) => {
  return `${new URL(window.location.href).origin}/invite/${encodeURIComponent(capUri)}`;
};
// Shared between the components using this hook, so that they don't each create a link.
const pendingCreations = new Map<string, Promise<string>>();

/**
 * Loads or creates a contact link.
 * @returns A contact link that can be used to invite others to one's profile.
 */
const useContactLink = () => {
  const { data: identity } = useGetIdentity();
  const { fetch: fetchFn } = useDataProvider<SemanticDataProvider>();
  const profileData = identity?.profileData;
  const webIdDoc = identity?.webIdData;

  const { data: credentials, isSuccess: credentialsLoaded } = useGetList('VerifiableCredential', {
    // The default page of 25 could leave the invite link out, and a new one would be created each time.
    pagination: { page: 1, perPage: 1000 }
  });
  const queryClient = useQueryClient();

  const [contactLink, setContactLink] = useState<string | undefined>(undefined);
  const [status, setStatus] = useState<'loaded' | 'loading' | 'error'>('loading');
  const [error, setError] = useState<Error | undefined>(undefined);

  const [creatingLink, setCreatingLink] = useState(false);

  useEffect(() => {
    if (!contactLink && !creatingLink && profileData?.describes && credentials && credentialsLoaded) {
      // Try to find an invite link record in the VCs.
      const inviteCapability = findInviteCredential(credentials);

      if (inviteCapability) {
        setContactLink(inviteLinkFromCapUri(inviteCapability.id));
        setStatus('loaded');
      } else {
        setCreatingLink(true);
        const profileUri = profileData.id;
        let creation = pendingCreations.get(profileUri);
        if (!creation) {
          creation = createContactCapability(fetchFn, webIdDoc, profileData) as Promise<string>;
          pendingCreations.set(profileUri, creation);
          creation.catch(() => pendingCreations.delete(profileUri));
        }
        creation
          .then(vcLink => {
            setContactLink(inviteLinkFromCapUri(vcLink));
            setStatus('loaded');
            // Invalidate cache
            queryClient.refetchQueries('VerifiableCredential');
          })
          .catch(error => {
            setStatus('error');
            setContactLink(undefined);
            setError(error);
          });
      }
    }
  }, [profileData, contactLink, credentials, creatingLink, credentialsLoaded]);

  return { contactLink, status, error };
};

export default useContactLink;
