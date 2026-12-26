import React from 'react';
import { ListButton, EditButton, useShowContext, usePermissions } from 'react-admin';
import { Box } from '@mui/material';
import PageHeader from './PageHeader';
import SplitView from './SplitView';
import type { ReactElement, ReactNode } from 'react';
import type { SplitViewProps } from './SplitView';

export interface ShowViewProps {
  asides?: SplitViewProps['asides'];
  title?: ReactNode;
  /** Buttons shown beside the title, in black; defaults to the list button and, for writers, the edit button. */
  actions?: ReactElement[];
  children?: ReactNode;
}

const ShowView = ({ asides, title, actions, children }: ShowViewProps) => {
  const { record } = useShowContext();
  const { permissions } = usePermissions(record?.id);
  return (
    <SplitView asides={asides}>
      <PageHeader
        title={title}
        actions={
          <>
            {actions ? (
              actions.map((action, i) => React.cloneElement(action, { key: i }))
            ) : (
              <>
                <ListButton />
                {permissions && permissions.some((p: { 'acl:mode': string }) => p['acl:mode'] === 'acl:Write') && (
                  <EditButton />
                )}
              </>
            )}
          </>
        }
      />
      <Box mb={3}>{children}</Box>
    </SplitView>
  );
};

export default ShowView;
