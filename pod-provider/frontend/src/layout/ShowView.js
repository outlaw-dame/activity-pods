import React from 'react';
import { ListButton, EditButton, useShowContext, usePermissions } from 'react-admin';
import { Box } from '@mui/material';
import PageHeader from './PageHeader';
import SplitView from './SplitView';

const ShowView = ({ asides, title, actions, children }) => {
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
                {permissions && permissions.some(p => p['acl:mode'] === 'acl:Write') && <EditButton />}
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
