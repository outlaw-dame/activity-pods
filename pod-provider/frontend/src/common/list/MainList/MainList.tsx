import React from 'react';
import { useTranslate, getFieldLabelTranslationArgs, useRecordContext, useResourceContext } from 'react-admin';
import { Box } from '@mui/material';
import makeStyles from '@mui/styles/makeStyles';
import LargeLabel from './LargeLabel';
import { colors } from '../../../config/tokens';
import type { ComponentType, ReactNode } from 'react';
import type { ReactElement } from 'react';

/** A react-admin field element; MainList lists the ones whose source is set on the record. */
type MainListField = ReactElement<{ source: string; label?: string | false }>;

const useStyles = makeStyles(() => ({
  divider: {
    paddingTop: 5,
    paddingBottom: 20,
    borderBottom: `1px solid ${colors.dark10}`,
    '&:last-child': {
      borderBottom: 'none'
    }
  }
}));

interface MainListProps {
  children?: MainListField | null | false | undefined | (MainListField | null | false | undefined)[];
  divider?: boolean;
  Label?: ComponentType<{ children?: ReactNode }>;
}

const MainList = ({ children, divider, Label = LargeLabel }: MainListProps) => {
  const translate = useTranslate();
  const classes = useStyles();
  const record = useRecordContext();
  const resource = useResourceContext();
  if (!record) return null;

  return (
    <Box>
      {React.Children.map(children, field =>
        React.isValidElement<MainListField['props']>(field) && record[field.props.source] ? (
          <div key={field.props.source} className={divider ? classes.divider : undefined}>
            {field.props.label !== false ? (
              <>
                <Label>
                  {translate(
                    ...getFieldLabelTranslationArgs({
                      label: field.props.label,
                      resource,
                      source: field.props.source
                    })
                  )}
                </Label>
                {field}
              </>
            ) : (
              field
            )}
          </div>
        ) : null
      )}
    </Box>
  );
};

export default MainList;
