import React from 'react';
import { Typography } from '@mui/material';
import makeStyles from '@mui/styles/makeStyles';
import type { TypographyProps } from '@mui/material';
import type { Theme } from '@mui/material/styles';

const useStyles = makeStyles((theme: Theme) => ({
  subTitle: {
    marginTop: theme.spacing(5),
    marginBottom: theme.spacing(1.5)
  },
  subTitleSpan: {
    color: theme.palette.primary.contrastText,
    backgroundColor: theme.palette.primary.main,
    paddingTop: theme.spacing(0.75),
    paddingBottom: theme.spacing(0),
    paddingLeft: theme.spacing(2),
    paddingRight: theme.spacing(5)
  }
}));

const LargeLabel = ({ children, ...rest }: TypographyProps) => {
  const classes = useStyles();
  return (
    <Typography variant="h5" className={classes.subTitle} {...rest}>
      <span className={classes.subTitleSpan}>{children}</span>
    </Typography>
  );
};

export default LargeLabel;
