import React from 'react';
import { Avatar } from '@mui/material';
import { useRecordContext } from 'react-admin';
import type { AvatarProps } from '@mui/material';

const AvatarField = ({ source, ...rest }: { source: string; label?: string } & AvatarProps) => {
  const record = useRecordContext();
  if (!record) return null;
  return <Avatar src={record[source]} {...rest} />;
};

export default AvatarField;
