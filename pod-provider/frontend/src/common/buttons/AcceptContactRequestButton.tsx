import React, { useCallback } from 'react';
import { useNotify, useTranslate } from 'react-admin';
import { Button } from '@mui/material';
import type { ButtonProps } from '@mui/material';
import type { ReactNode } from 'react';

/** An Offer activity, whose object is an Add of the sender's profile, as kept in the apods:contactRequests collection. */
export interface ContactRequestActivity {
  id: string;
  actor: string;
  content?: string;
  /** Set when the request comes from a shared event: it can then be ignored rather than rejected. */
  context?: string;
  object: { type?: string; actor?: string; object: string };
  [key: string]: unknown;
}

/** Props shared by the Accept, Ignore and Reject contact request buttons. Any other prop goes to MUI's Button. */
export interface ContactRequestButtonProps extends Omit<ButtonProps, 'color'> {
  activity: ContactRequestActivity;
  /** Called 3 seconds after the activity is posted. */
  refetch: () => unknown;
  children?: ReactNode;
  /**
   * 'grey' is passed by the contact request cards but is not a colour MUI's Button knows (the theme's grey palette
   * has no main shade), so the button keeps its default colour for it.
   */
  color?: ButtonProps['color'] | 'grey';
}
import { useOutbox, ACTIVITY_TYPES } from '@semapps/activitypub-components';

const AcceptContactRequestButton = ({ activity, refetch, children, ...rest }: ContactRequestButtonProps) => {
  const outbox = useOutbox();
  const notify = useNotify();
  const translate = useTranslate();

  const accept = useCallback(async () => {
    try {
      await outbox.post({
        type: ACTIVITY_TYPES.ACCEPT,
        actor: outbox.owner,
        object: activity.id,
        to: activity.actor
      });
      notify('app.notification.contact_request_accepted');
      setTimeout(refetch, 3000);
    } catch (e) {
      notify((e as Error).message, { type: 'error' });
    }
  }, [outbox, notify, refetch, activity]);

  if (!activity) return null;

  return (
    <Button onClick={accept} {...(rest as ButtonProps)}>
      {children || translate('app.action.accept_contact_request')}
    </Button>
  );
};

export default AcceptContactRequestButton;
