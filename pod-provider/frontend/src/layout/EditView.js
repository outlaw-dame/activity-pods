import React from 'react';
import { ListButton, ShowButton, RecordRepresentation } from 'react-admin';
import { Box, Card } from '@mui/material';
import PageHeader from './PageHeader';

const EditView = ({ title, actions = [<ListButton />, <ShowButton />], children }) => (
  <>
    <PageHeader
      title={title || <RecordRepresentation />}
      actions={<>{actions.map((action, key) => React.cloneElement(action, { key }))}</>}
    />
    <Box>
      <Card>{children}</Card>
    </Box>
  </>
);

export default EditView;
