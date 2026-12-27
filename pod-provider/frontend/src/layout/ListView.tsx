import React from 'react';
import { CreateButton, useListContext } from 'react-admin';
import PageHeader from './PageHeader';
import SplitView from './SplitView';
import type { ReactElement, ReactNode } from 'react';
import type { SplitViewProps } from './SplitView';

export interface ListViewProps {
  asides?: SplitViewProps['asides'];
  /** Buttons shown beside the title. */
  actions?: ReactElement[];
  /** Defaults to the list's default title. */
  title?: ReactNode;
  children?: ReactNode;
  /** Whether the default Create button shows; List sets it from the resource and the user's rights. */
  hasCreate?: boolean;
}

const ListView = ({ asides, actions, title, children, hasCreate }: ListViewProps) => {
  const shownActions = actions ?? (hasCreate ? [<CreateButton />] : []);
  const { defaultTitle } = useListContext();
  return (
    <SplitView asides={asides}>
      <PageHeader
        title={title || defaultTitle}
        actions={<>{shownActions.map((action, key) => React.cloneElement(action, { key }))}</>}
      />
      {children}
    </SplitView>
  );
};

export default ListView;
