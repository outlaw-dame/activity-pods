import React from 'react';
import { CreateButton, useListContext } from 'react-admin';
import { Box, Typography, Grid } from '@mui/material';
import SplitView from './SplitView';
import type { ReactElement, ReactNode } from 'react';
import type { SplitViewProps } from './SplitView';

export interface ListViewProps {
  asides?: SplitViewProps['asides'];
  /** Buttons shown beside the title, in black. */
  actions?: ReactElement[];
  /** Defaults to the list's default title. */
  title?: ReactNode;
  children?: ReactNode;
  /** Whether the default Create button shows; List sets it from the resource and the user's rights. */
  hasCreate?: boolean;
}

const ListView = ({ asides, actions, title, children, hasCreate }: ListViewProps) => {
  const shownActions = actions ?? (hasCreate ? [<CreateButton />] : []);
  const { defaultTitle } = useListContext();
  return (
    <SplitView asides={asides}>
      <Grid container sx={{ mt: 2 }}>
        <Grid item xs={8} sm={7}>
          <Typography variant="h2" component="h1" noWrap>
            {title || defaultTitle}
          </Typography>
        </Grid>
        <Grid item xs={4} sm={5}>
          <Box display="flex" alignItems="middle" justifyContent="right">
            {shownActions.map((action, key) => React.cloneElement(action, { key, color: 'black' }))}
          </Box>
        </Grid>
      </Grid>
      {children}
    </SplitView>
  );
};

export default ListView;
