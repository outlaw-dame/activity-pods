import React from 'react';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import Create from '../../layout/Create';
import TagForm from './TagForm';
import type { CreateProps } from '../../layout/Create';

export const TagCreate = (props: CreateProps) => {
  const { identity } = useCheckAuthenticated(undefined);
  if (!identity) return null;
  return (
    <Create {...props}>
      <TagForm />
    </Create>
  );
};

export default TagCreate;
