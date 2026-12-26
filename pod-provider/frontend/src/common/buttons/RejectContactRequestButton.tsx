import React, { useCallback } from 'react';
import { useNotify, useTranslate } from 'react-admin';
import { Button } from '@mui/material';
import type { ButtonProps } from '@mui/material';
import type { ContactRequestButtonProps } from './AcceptContactRequestButton';
import { useOutbox, ACTIVITY_TYPES } from '@semapps/activitypub-components';

const RejectContactRequestButton = ({ activity, refetch, children, ...rest }: ContactRequestButtonProps) => {
  const outbox = useOutbox();
  const notify = useNotify();
  const translate = useTranslate();

  const reject = useCallback(async () => {
    try {
      await outbox.post({
        type: ACTIVITY_TYPES.REJECT,
        actor: outbox.owner,
        object: activity.id,
        to: activity.actor
      });
      notify('app.notification.contact_request_rejected');
      setTimeout(refetch, 3000);
    } catch (e) {
      notify((e as Error).message, { type: 'error' });
    }
  }, [outbox, refetch, notify, activity]);

  if (!activity) return null;

  return (
    <Button onClick={reject} {...(rest as ButtonProps)}>
      {children || translate('app.action.reject_contact_request')}
    </Button>
  );
};

export default RejectContactRequestButton;
