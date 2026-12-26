import React from 'react';
import { ResourceContextProvider, ShowContextProvider, useShowController } from 'react-admin';
import ShowView from './ShowView';
import type { ShowControllerProps } from 'react-admin';
import type { ShowViewProps } from './ShowView';

export type ShowProps = ShowControllerProps & ShowViewProps;

const Show = (props: ShowProps) => {
  const controllerProps = useShowController(props);
  return (
    <ResourceContextProvider value={props.resource}>
      <ShowContextProvider value={controllerProps}>
        <ShowView {...props} {...controllerProps} />
      </ShowContextProvider>
    </ResourceContextProvider>
  );
};

export default Show;
