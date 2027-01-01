import { useTranslate } from 'react-admin';
import { Alert } from '@mui/material';

/** In place of the email and password of an identity that has none: they are its main identity's. */
const SharedSignInNote = () => {
  const translate = useTranslate();
  return (
    <Alert severity="info" sx={{ mt: 1 }}>
      {translate('app.identities.shared_sign_in')}
    </Alert>
  );
};

export default SharedSignInNote;
