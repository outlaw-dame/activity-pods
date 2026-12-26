import React from 'react';
import { Box } from '@mui/material';
import type { SxProps, Theme } from '@mui/material';
import type { HTMLAttributes, ReactNode } from 'react';

interface ValueFieldProps extends HTMLAttributes<HTMLSpanElement> {
  value: ReactNode;
  /** Read by react-admin's layouts, not shown by the field itself. */
  addLabel?: boolean;
  label?: string;
  sx?: SxProps<Theme>;
}

// Simple TextField which display a given value, without looking at the record
const ValueField = ({ value, addLabel, label, ...rest }: ValueFieldProps) => {
  // An unkeyed fragment returned by a component renders exactly like its content.
  return (
    <>
      {value && (
        <Box component="span" {...rest}>
          {value}
        </Box>
      )}
    </>
  );
};

ValueField.defaultProps = {
  addLabel: true
};

export default ValueField;
