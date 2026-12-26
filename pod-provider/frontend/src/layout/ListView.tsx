import React from 'react';
import { CreateButton, useListContext } from 'react-admin';
import PageHeader from './PageHeader';
import SplitView from './SplitView';
import type { ReactElement, ReactNode } from 'react';
import type { SplitViewProps } from './SplitView';

export interface ListViewProps {
  asides?: SplitViewProps['asides'];
  /** Buttons shown beside the title, in black. */
  actions?: ReactElement[];
  /** Defaults to the list's default title. */
  title?: ReactNode;
  children?: ReactNode;
  /** Passed by List, but not read here: the actions are shown as given. */
  hasCreate?: boolean;
}

const ListView = ({ asides, actions = [<CreateButton />], title, children }: ListViewProps) => {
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
