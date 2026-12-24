import React, { createContext, useContext } from 'react';
import { createPortal } from 'react-dom';
import { Box, Typography } from '@mui/material';

/** DOM nodes of the top bar in which the current page renders its title and its actions. */
export const PageHeaderContext = createContext(null);

const PageHeader = ({ title, actions }) => {
  const slots = useContext(PageHeaderContext);

  const titleElement = (
    <Typography variant="h2" component="h1" noWrap sx={{ lineHeight: 1.6 }}>
      {title}
    </Typography>
  );

  if (!slots) {
    return (
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1, my: 2 }}>
        {titleElement}
        {actions}
      </Box>
    );
  }

  return (
    <>
      {slots.title && createPortal(titleElement, slots.title)}
      {slots.actions && actions && createPortal(actions, slots.actions)}
    </>
  );
};

export default PageHeader;
