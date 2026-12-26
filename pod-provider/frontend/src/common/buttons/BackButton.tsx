import React from 'react';
import { Link } from 'react-router-dom';
import { useTranslate, Button } from 'react-admin';
import ArrowBackIcon from '@mui/icons-material/ArrowBack';
import type { ButtonProps } from 'react-admin';
import type { To } from 'react-router-dom';

const BackButton = ({ to, color }: { to: To; color?: ButtonProps['color'] }) => {
  const translate = useTranslate();
  return (
    <Link to={to}>
      <Button label={translate('ra.action.back')} color={color}>
        <ArrowBackIcon />
      </Button>
    </Link>
  );
};

export default BackButton;
