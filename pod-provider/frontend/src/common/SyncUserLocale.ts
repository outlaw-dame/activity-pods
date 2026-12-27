import { useEffect } from 'react';
import { useGetIdentity, useLocaleState } from 'react-admin';
import { availableLocales } from '../config/i18nProvider';
import { matchLocale } from '../utils/matchLocale';

// Set the app locale to the user's locale, if it is set
const SyncUserLocale = () => {
  const [locale, setLocale] = useLocaleState();
  const { data: identity } = useGetIdentity();

  useEffect(() => {
    const userLocale = matchLocale(identity?.webIdData?.['schema:knowsLanguage'], availableLocales);
    if (userLocale && userLocale !== locale) setLocale(userLocale);
  }, [locale, setLocale, identity]);

  // Renders nothing (React renders undefined and null alike).
  return null;
};

export default SyncUserLocale;
