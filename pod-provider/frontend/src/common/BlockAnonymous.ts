import { useCheckAuthenticated } from '@semapps/auth-provider';
import { createElement, Fragment } from 'react';
import type { ReactNode } from 'react';

interface BlockAnonymousProps {
  /** Shown to an anonymous visitor (a translation key); defaults to react-admin's own message. */
  message?: string;
  children?: ReactNode;
}

const BlockAnonymous = ({ message, children }: BlockAnonymousProps) => {
  const { identity } = useCheckAuthenticated(message);
  if (identity?.id) {
    // An unkeyed fragment returned by a component renders exactly like its children.
    return createElement(Fragment, null, children);
  } else {
    return null;
  }
};

export default BlockAnonymous;
