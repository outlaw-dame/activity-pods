import React from 'react';
import type { HTMLAttributes, ReactNode } from 'react';

interface ValueFieldProps extends HTMLAttributes<HTMLSpanElement> {
  value: ReactNode;
  addLabel?: boolean;
  label?: string;
}

// Simple TextField which display a given value, without looking at the record
const ValueField = ({ value, addLabel, ...rest }: ValueFieldProps) => {
  // An unkeyed fragment returned by a component renders exactly like its content.
  return <>{value && <span {...rest}>{value}</span>}</>;
};

ValueField.defaultProps = {
  addLabel: true
};

export default ValueField;
