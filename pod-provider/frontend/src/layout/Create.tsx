import React from 'react';
import { ResourceContextProvider, CreateContextProvider, useCreateController } from 'react-admin';
import CreateView from './CreateView';
import type { CreateControllerProps } from 'react-admin';
import type { CreateViewProps } from './CreateView';

export type CreateProps = CreateControllerProps & CreateViewProps;

const Create = (props: CreateProps) => {
  const controllerProps = useCreateController(props);
  return (
    <ResourceContextProvider value={props.resource}>
      <CreateContextProvider value={controllerProps}>
        <CreateView {...props} {...controllerProps} />
      </CreateContextProvider>
    </ResourceContextProvider>
  );
};

export default Create;
