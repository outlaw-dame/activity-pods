import React, { useMemo } from 'react';
import {
  ResourceContextProvider,
  ListContextProvider,
  useListController,
  usePermissions,
  useResourceContext,
  useResourceDefinition
} from 'react-admin';
import { useGetCreateContainerUri } from '@semapps/semantic-data-provider';
import ListView from './ListView';
import { arrayOf } from '../utils';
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
  // The resource comes from the props or, on a resource's own list page, from the route's resource context.
  const resource = useResourceContext(props);
  const getCreateContainerUri = useGetCreateContainerUri();
  // getCreateContainerUri throws when the Pod has no container, or several, for the resource's types. The list
  // still shows then, without a Create button, rather than the page failing.
  const createContainerUri = useMemo(() => {
    if (!resource) return undefined;
    try {
      return getCreateContainerUri(resource);
    } catch (e) {
      console.warn(`No single container to create ${resource} in`, e);
      return undefined;
    }
  }, [getCreateContainerUri, resource]);
  const { permissions } = usePermissions(createContainerUri);
  // A list shows Create when its resource has a create view (or the caller says so) and the user may add to it.
  const { hasCreate: resourceHasCreate } = useResourceDefinition({ resource });
  const mayCreate = props.hasCreate ?? resourceHasCreate;
  return (
    <ResourceContextProvider value={props.resource}>
      <ListContextProvider value={controllerProps}>
        <ListView
          {...controllerProps}
          {...props}
          hasCreate={
            !!mayCreate &&
            !!createContainerUri &&
            !!permissions &&
            permissions.some((p: { 'acl:mode': string | string[] }) =>
              // An authorization can name one mode or several.
              arrayOf(p['acl:mode']).some(mode => ['acl:Append', 'acl:Write', 'acl:Control'].includes(mode))
            )
          }
        />
      </ListContextProvider>
    </ResourceContextProvider>
  );
};

export default List;
