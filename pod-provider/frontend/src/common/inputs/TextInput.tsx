import React from 'react';
import { TextField } from '@mui/material';
import type { TextFieldProps } from '@mui/material';

/** A react-final-form style field: its meta and input props, plus any TextField prop. */
type TextInputProps = {
  meta: { touched?: boolean; error?: string };
  input: TextFieldProps;
} & TextFieldProps;

const TextInput = ({ meta: { touched, error }, input: inputProps, ...props }: TextInputProps) => (
  <TextField error={!!(touched && error)} helperText={touched && error} {...inputProps} {...props} fullWidth />
);

export default TextInput;
