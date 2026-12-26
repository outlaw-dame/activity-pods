import React from 'react';
import { ResourceContextProvider, ListContextProvider, useListController, usePermissions } from 'react-admin';
import { useCreateContainerUri } from '@semapps/semantic-data-provider';
import ListView from './ListView';
import type { ListControllerProps } from 'react-admin';
import type { ListViewProps } from './ListView';

export type ListProps = ListControllerProps &
  ListViewProps & {
    /** Show the create button; only kept when the user may also add to the resource's container. */
    hasCreate?: boolean;
    /** Passed on to ListView, which shows no pagination itself. */
    pagination?: false;
  };

const List = (props: ListProps) => {
  const controllerProps = useListController(props);
  // The resource is unset when it comes from the route's resource context; the hook then returns undefined.
  const createContainerUri = useCreateContainerUri(props.resource as string);
  const { permissions } = usePermissions(createContainerUri);
  return (
    <ResourceContextProvider value={props.resource}>
      <ListContextProvider value={controllerProps}>
        <ListView
          {...controllerProps}
          {...props}
          hasCreate={
            props.hasCreate &&
            !!permissions &&
            permissions.some((p: { 'acl:mode': string }) =>
              ['acl:Append', 'acl:Write', 'acl:Control'].includes(p['acl:mode'])
            )
          }
        />
      </ListContextProvider>
    </ResourceContextProvider>
  );
};

export default List;
