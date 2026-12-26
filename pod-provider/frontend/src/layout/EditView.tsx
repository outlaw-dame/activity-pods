import React from 'react';
import { ListButton, ShowButton, RecordRepresentation } from 'react-admin';
import { Box, Card } from '@mui/material';
import PageHeader from './PageHeader';
import type { ReactElement, ReactNode } from 'react';

export interface EditViewProps {
  /** Defaults to the record's representation. */
  title?: ReactNode;
  /** Buttons shown beside the title, in black. */
  actions?: ReactElement[];
  children?: ReactNode;
}

const EditView = ({ title, actions = [<ListButton />, <ShowButton />], children }: EditViewProps) => (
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
