import React, { useMemo, useCallback } from 'react';
import { useTranslate } from 'react-admin';
import { Box, Button } from '@mui/material';
import { Link } from 'react-router-dom';
import { useCollection } from '@semapps/activitypub-components';
import AddContactButton from './buttons/AddContactButton';
import RemoveContactButton from './buttons/RemoveContactButton';
import AcceptContactRequestButton from './buttons/AcceptContactRequestButton';
import RejectContactRequestButton from './buttons/RejectContactRequestButton';
import IgnoreContactRequestButton from './buttons/IgnoreContactRequestButton';
import IgnoreContactButton from './buttons/IgnoreContactButton';
import type useActor from '../hooks/useActor';

interface ContactActionsProps {
  /** The actor, as useActor returns it. */
  actor: ReturnType<typeof useActor>;
  publicProfileOnly?: boolean;
}

const ContactActions = ({ actor, publicProfileOnly }: ContactActionsProps) => {
  const translate = useTranslate();
  const { items: contacts, refetch: refetchContacts } = useCollection('apods:contacts');
  const { items: contactRequests, refetch: refetchRequests } = useCollection('apods:contactRequests');

  const contactRequest = useMemo(
    () => contactRequests?.find(activity => activity.actor === actor.id),
    [contactRequests, actor]
  );

  const refetchAll = useCallback(async () => {
    await Promise.all([refetchContacts(), refetchRequests()]);
  }, [refetchContacts, refetchRequests]);

  return (
    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
      {!actor.isLoggedUser &&
        (contacts?.includes(actor.id) ? (
          <RemoveContactButton refetch={refetchContacts} variant="contained" color="primary" />
        ) : (
          <AddContactButton refetch={refetchContacts} variant="contained" color="primary" />
        ))}
      {contactRequest && (
        <>
          <AcceptContactRequestButton
            activity={contactRequest}
            refetch={refetchAll}
            variant="contained"
            color="primary"
          />
          {contactRequest.context ? (
            <IgnoreContactRequestButton activity={contactRequest} refetch={refetchAll} variant="outlined" />
          ) : (
            <RejectContactRequestButton activity={contactRequest} refetch={refetchAll} variant="outlined" />
          )}
        </>
      )}
      {!actor.isLoggedUser && !contactRequest && <IgnoreContactButton variant="outlined" />}
      {actor.isLoggedUser && (
        <Button
          component={Link}
          to={publicProfileOnly ? '/settings/profiles/public' : '/settings/profiles/private'}
          variant="contained"
        >
          {translate('app.action.edit_profile')}
        </Button>
      )}
    </Box>
  );
};

export default ContactActions;
