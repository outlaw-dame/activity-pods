import React from 'react';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import Create from '../../layout/Create';
import TagForm from './TagForm';
import type { CreateProps } from '../../layout/Create';

export const TagCreate = (props: CreateProps) => {
  const { identity } = useCheckAuthenticated(undefined);
  if (!identity) return null;
  return (
    // After creating a group, go back to the list of groups.
    <Create redirect="list" {...props}>
      <TagForm />
    </Create>
  );
};

export default TagCreate;
