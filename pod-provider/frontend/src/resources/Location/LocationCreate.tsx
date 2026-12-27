import React from 'react';
import { useTranslate } from 'react-admin';
import { useCheckAuthenticated } from '@semapps/auth-provider';
import Create from '../../layout/Create';
import LocationForm from './LocationForm';

export const LocationCreate = () => {
  const { identity } = useCheckAuthenticated(undefined);
  const translate = useTranslate();
  if (!identity) return null;
  return (
    // After adding an address, go back to the list of addresses.
    <Create redirect="list">
      <LocationForm
        defaultValues={{ 'vcard:given-name': translate('app.user.location', { name: identity?.fullName }) }}
      />
    </Create>
  );
};

export default LocationCreate;
