import React, { useMemo } from 'react';
import { Link } from 'react-router-dom';
import { Card } from '@mui/material';
import { useGetIdentity } from 'react-admin';
import ShowView from '../../layout/ShowView';
import JsonView from '@uiw/react-json-view';
import BackButton from '../../common/buttons/BackButton';
import ResourceCard from '../../common/cards/ResourceCard';
import { useContainersByTypes, useCompactPredicate } from '@semapps/semantic-data-provider';
import { isStorageUri } from '../../utils';
import type { Identifier } from 'react-admin';

// isStorageUri answers falsy for an unset address or WebID; its declared type only takes strings.
const isStorageUriOrUnset = isStorageUri as (
  url: string | undefined,
  webId: Identifier | undefined
) => string | boolean | undefined;

/** A resource of the Pod, as JSON-LD: any predicate may be there. */
type JsonLdResource = Record<string, any>;

// useCompactPredicate skips an unset predicate in its own code; its declared type only takes a string.
const useOptionalCompactPredicate = useCompactPredicate as (
  predicate: string | undefined,
  context?: string | string[] | Record<string, string>
) => string | undefined;

// ResourceCard reads labelPredicate as a key, so it also takes none; its type wants one.
const ResourceCardWithOptionalLabel = ResourceCard as (props: {
  resource: JsonLdResource;
  labelPredicate?: string;
}) => ReturnType<typeof ResourceCard>;

interface DataResourceScreenProps {
  resourceData: JsonLdResource;
}

const DataResourceScreen = ({ resourceData }: DataResourceScreenProps) => {
  const { data: identity } = useGetIdentity();
  const [container] = useContainersByTypes(resourceData.type || resourceData['@type']);
  const labelPredicate = useOptionalCompactPredicate(container?.labelPredicate, resourceData['@context']);

  return (
    <ShowView
      title={(labelPredicate && resourceData[labelPredicate]) || resourceData.id || resourceData['@id']}
      actions={[
        container ? <BackButton to={`/data/${encodeURIComponent(String(container.uri))}`} /> : <BackButton to="/data" />
      ]}
      asides={[<ResourceCardWithOptionalLabel resource={resourceData} labelPredicate={labelPredicate} />]}
    >
      <Card sx={{ p: 2, overflowX: 'auto' }}>
        <JsonView
          value={resourceData}
          shortenTextAfterLength={0}
          displayDataTypes={false}
          displayObjectSize={false}
          enableClipboard={false}
          highlightUpdates={false}
          style={{ minWidth: '750px' }}
        >
          <JsonView.String
            render={({ children, style, ...rest }, { value, keyName }) => {
              // This renderer is for string values only.
              if (
                typeof value === 'string' &&
                isStorageUriOrUnset(value, identity?.id) &&
                value !== (resourceData.id || resourceData['@id'])
              ) {
                return (
                  <Link to={`/data/${encodeURIComponent(value)}`} style={{ ...style, cursor: 'pointer' }} {...rest}>
                    {children}
                  </Link>
                );
              } else {
                return (
                  <span style={style} {...rest}>
                    {children}
                  </span>
                );
              }
            }}
          />
        </JsonView>
      </Card>
    </ShowView>
  );
};

export default DataResourceScreen;
