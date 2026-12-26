import React from 'react';
import { SaveButton, Toolbar } from 'react-admin';
import type { ToolbarProps } from 'react-admin';

const ToolbarWithoutDelete = (props: ToolbarProps) => (
  <Toolbar {...props}>
    <SaveButton />
  </Toolbar>
);

export default ToolbarWithoutDelete;
