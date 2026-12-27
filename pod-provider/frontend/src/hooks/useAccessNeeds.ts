import { useEffect, useState } from 'react';
import { fetchUtils } from 'react-admin';
import { arrayOf } from '../utils';

/** A JSON-LD document fetched from the app's server (an access need, an access grant, an application...). */
export interface JsonLdDocument {
  id: string;
  [key: string]: any;
}

/** An access need of an app: a fetched interop:AccessNeed document, or a special right such as 'apods:ReadInbox'. */
export type AccessNeed = JsonLdDocument | string;

const useAccessNeeds = (application: JsonLdDocument | undefined) => {
  const [requiredAccessNeeds, setRequiredAccessNeeds] = useState<AccessNeed[]>([]);
  const [optionalAccessNeeds, setOptionalAccessNeeds] = useState<AccessNeed[]>([]);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | false>(false);

  useEffect(() => {
    (async () => {
      try {
        if (application && !loading && !loaded && !error) {
          setLoading(true);
          for (const accessNeedGroupUri of arrayOf(application['interop:hasAccessNeedGroup'])) {
            const { json: accessNeedGroup } = await fetchUtils.fetchJson(accessNeedGroupUri);
            for (const accessNeedUri of arrayOf(accessNeedGroup['interop:hasAccessNeed'])) {
              const { json: accessNeed } = await fetchUtils.fetchJson(accessNeedUri);
              if (accessNeedGroup['interop:accessNecessity'] === 'interop:AccessRequired') {
                setRequiredAccessNeeds(a => [...a, accessNeed]);
              } else {
                setOptionalAccessNeeds(a => [...a, accessNeed]);
              }
            }
            for (const specialRight of arrayOf(accessNeedGroup['apods:hasSpecialRights'])) {
              if (accessNeedGroup['interop:accessNecessity'] === 'interop:AccessRequired') {
                setRequiredAccessNeeds(a => [...a, specialRight]);
              } else {
                setOptionalAccessNeeds(a => [...a, specialRight]);
              }
            }
          }
          setLoaded(true);
          setLoading(false);
        }
      } catch (e) {
        console.error(e);
        setLoading(false);
        setError((e as Error).message);
      }
    })();
  }, [
    application,
    setRequiredAccessNeeds,
    setOptionalAccessNeeds,
    loading,
    setLoading,
    loaded,
    setLoaded,
    error,
    setError
  ]);

  return { requiredAccessNeeds, optionalAccessNeeds, loading, loaded, error };
};

export default useAccessNeeds;
