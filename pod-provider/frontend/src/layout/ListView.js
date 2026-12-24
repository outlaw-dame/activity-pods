import React from 'react';
import { CreateButton, useListContext } from 'react-admin';
import PageHeader from './PageHeader';
import SplitView from './SplitView';

const ListView = ({ asides, actions = [<CreateButton />], title, children }) => {
  const { defaultTitle } = useListContext();
  return (
    <SplitView asides={asides}>
      <PageHeader
        title={title || defaultTitle}
        actions={<>{actions.map((action, key) => React.cloneElement(action, { key }))}</>}
      />
      {children}
    </SplitView>
  );
};

export default ListView;
