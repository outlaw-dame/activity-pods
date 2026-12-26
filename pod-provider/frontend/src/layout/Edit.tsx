import React from 'react';
import { ResourceContextProvider, EditContextProvider, useEditController } from 'react-admin';
import EditView from './EditView';
import type { EditControllerProps } from 'react-admin';
import type { EditViewProps } from './EditView';

export type EditProps = EditControllerProps & EditViewProps;

const Edit = (props: EditProps) => {
  const controllerProps = useEditController(props);
  return (
    <ResourceContextProvider value={props.resource}>
      <EditContextProvider value={controllerProps}>
        <EditView {...props} {...controllerProps} />
      </EditContextProvider>
    </ResourceContextProvider>
  );
};

export default Edit;
