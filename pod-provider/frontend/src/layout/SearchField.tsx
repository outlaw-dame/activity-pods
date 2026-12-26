import React from 'react';
import { useTranslate } from 'react-admin';
import { InputAdornment, TextField } from '@mui/material';
import SearchIcon from '@mui/icons-material/Search';
import { colors, fieldSx } from '../config/tokens';
import type { SystemStyleObject } from '@mui/system';
import type { Theme } from '@mui/material/styles';

interface SearchFieldProps {
  value: string;
  onChange: (value: string) => void;
  sx?: SystemStyleObject<Theme>;
}

const SearchField = ({ value, onChange, sx }: SearchFieldProps) => {
  const translate = useTranslate();
  const label = translate('app.dashboard.search');
  return (
    <TextField
      variant="outlined"
      margin="none"
      type="search"
      size="small"
      value={value}
      onChange={e => onChange(e.target.value)}
      placeholder={label}
      inputProps={{ 'aria-label': label }}
      InputProps={{
        startAdornment: (
          <InputAdornment position="start" sx={{ mr: 0.5 }}>
            <SearchIcon sx={{ fontSize: 18, color: colors.text }} />
          </InputAdornment>
        )
      }}
      sx={{ ...fieldSx, width: { xs: '100%', sm: 199 }, ...sx }}
    />
  );
};

export default SearchField;
