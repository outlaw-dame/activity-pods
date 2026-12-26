import React from 'react';
import { useTranslate, getFieldLabelTranslationArgs, useRecordContext, useResourceContext } from 'react-admin';
import { Box, Grid, Typography } from '@mui/material';

import makeStyles from '@mui/styles/makeStyles';
import type { ReactElement } from 'react';

/** A field element listed here: a react-admin field (with a source), or a field given its value directly. */
export type ListedField = ReactElement<{ source?: string; value?: unknown; label?: string | false }>;
/** The fields to list; empty slots (false, null, undefined) are skipped. */
export type ListedFields = ListedField | null | false | undefined | (ListedField | null | false | undefined)[];

const useStyles = makeStyles(() => ({
  line: {
    borderBottom: '1px solid #e0e0e0'
  },
  container: {
    marginTop: 0,
    marginBottom: 0
  },
  item: {
    padding: '12px !important'
  }
}));

const DetailsList = ({ children }: { children?: ListedFields }) => {
  const classes = useStyles();
  const translate = useTranslate();
  const record = useRecordContext();
  const resource = useResourceContext();
  if (!record) return null;

  return (
    <Box>
      {React.Children.map(children, (field, i) =>
        React.isValidElement<ListedField['props']>(field) &&
        (field.props.source ? record[field.props.source] : field.props.value) ? (
          <div key={i} className={classes.line}>
            {field.props.label !== false ? (
              <Grid container spacing={3} className={classes.container}>
                <Grid item xs={4} sm={3} className={classes.item}>
                  <Typography color="textSecondary" align="right" variant="body2">
                    {translate(
                      ...getFieldLabelTranslationArgs({
                        label: field.props.label,
                        resource,
                        source: field.props.source
                      })
                    )}
                  </Typography>
                </Grid>
                <Grid item xs={8} sm={9} className={classes.item}>
                  <Typography variant="body2" component="div">
                    {field}
                  </Typography>
                </Grid>
              </Grid>
            ) : (
              field
            )}
          </div>
        ) : null
      )}
    </Box>
  );
};

export default DetailsList;
