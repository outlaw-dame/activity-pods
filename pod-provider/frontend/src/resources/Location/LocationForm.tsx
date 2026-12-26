import React from 'react';
import { required, SimpleForm as RaSimpleForm, TextInput, useTranslate } from 'react-admin';
import { extractContext, LocationInput as SemappsLocationInput } from '@semapps/geo-components';
import type { ComponentType } from 'react';
import type { SimpleFormProps, TextInputProps } from 'react-admin';

/** A Mapbox geocoding feature, as LocationInput passes it to parse. */
interface MapboxFeature {
  place_name: string;
  place_type: string[];
  text: string;
  address?: string;
  center: [number, number];
  context?: unknown;
}

interface LocationInputProps extends Omit<TextInputProps, 'parse'> {
  mapboxConfig: { access_token: string | null; [option: string]: unknown };
  parse: (value: MapboxFeature) => unknown;
  optionText: (resource: Record<string, any>) => string;
}

// @semapps/geo-components declares LocationInput only by its defaultProps, with no call signature.
const LocationInput = SemappsLocationInput as unknown as ComponentType<LocationInputProps>;

// react-admin 4's SimpleForm has no redirect prop (a react-admin 3 one; redirection is set on Create and Edit).
// It is still passed, as before, so it is typed here.
const SimpleForm = RaSimpleForm as ComponentType<SimpleFormProps & { redirect?: string }>;

export const LocationForm = ({ defaultValues }: { defaultValues?: Record<string, unknown> }) => {
  const translate = useTranslate();
  return (
    <SimpleForm redirect="list" defaultValues={defaultValues}>
      <TextInput source="vcard:given-name" fullWidth />
      <LocationInput
        mapboxConfig={{
          access_token: CONFIG.MAPBOX_ACCESS_TOKEN,
          types: ['place', 'address'],
          country: ['fr', 'be', 'ch']
        }}
        source="vcard:hasAddress"
        parse={value => ({
          type: 'vcard:Address',
          'vcard:given-name': value.place_name,
          'vcard:locality': value.place_type[0] === 'place' ? value.text : extractContext(value.context, 'place'),
          'vcard:street-address': value.place_type[0] === 'address' ? [value.address, value.text].join(' ') : undefined,
          'vcard:postal-code': extractContext(value.context, 'postcode'),
          'vcard:country-name': extractContext(value.context, 'country'),
          'vcard:hasGeo': {
            'vcard:longitude': value.center[0],
            'vcard:latitude': value.center[1]
          }
        })}
        optionText={resource => resource['vcard:given-name']}
        validate={[required()]}
        fullWidth
        variant="filled"
      />
      <TextInput source="vcard:note" fullWidth helperText={translate('app.helper.location_comment')} />
    </SimpleForm>
  );
};

export default LocationForm;
