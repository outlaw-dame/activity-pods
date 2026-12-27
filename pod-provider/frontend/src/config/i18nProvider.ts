import { resolveBrowserLocale } from 'react-admin';
import type { StringMap, TranslationMessages } from 'react-admin';
import polyglotI18nProvider from 'ra-i18n-polyglot';
import raEnglishMessages from 'ra-language-english';
import raFrenchMessages from 'ra-language-french';
import { frenchMessages as authFrenchMessages, englishMessages as authEnglishMessages } from '@semapps/auth-provider';
import frAppMessages from './messages/fr';
import enAppMessages from './messages/en';
import esAppMessages from './messages/es';
import esAuthMessages from './messages/es.auth';
import esRaMessages from './messages/es.react-admin';
import ptAppMessages from './messages/pt';
import ptAuthMessages from './messages/pt.auth';
import ptRaMessages from './messages/pt.react-admin';
import jaAppMessages from './messages/ja';
import jaAuthMessages from './messages/ja.auth';
import jaRaMessages from './messages/ja.react-admin';
import * as resources from '../resources';

const messages: Record<string, TranslationMessages> = {
  fr: {
    ...raFrenchMessages,
    ...authFrenchMessages,
    ...frAppMessages
  },
  en: {
    ...raEnglishMessages,
    ...authEnglishMessages,
    ...enAppMessages
  },
  es: {
    ...esRaMessages,
    ...esAuthMessages,
    ...esAppMessages
  },
  pt: {
    ...ptRaMessages,
    ...ptAuthMessages,
    ...ptAppMessages
  },
  ja: {
    ...jaRaMessages,
    ...jaAuthMessages,
    ...jaAppMessages
  }
};

export const locales = [
  { locale: 'en', name: 'English' },
  { locale: 'fr', name: 'Français' },
  { locale: 'es', name: 'Español' },
  { locale: 'pt', name: 'Português' },
  { locale: 'ja', name: '日本語' }
];

// Filter locales based on the Pod provider settings
export const availableLocales = locales.filter(e => CONFIG.AVAILABLE_LOCALES.includes(e.locale));

/** The part of a resource definition read here: its messages, by locale. */
interface TranslatedResource {
  translations?: Record<string, StringMap>;
  [property: string]: unknown;
}
const resourceDefinitions: Record<string, TranslatedResource> = resources;

const getResourcesMessages = (lang: string): StringMap =>
  Object.fromEntries(
    Object.entries(resourceDefinitions).map(([k, v]) => [k, v.translations ? v.translations[lang] : {}])
  );

// The configured default locale, when the app has messages for it; English otherwise.
const fallbackLocale = availableLocales.some(l => l.locale === CONFIG.DEFAULT_LOCALE) ? CONFIG.DEFAULT_LOCALE : 'en';

const getMessages = (locale: string): TranslationMessages => {
  if (availableLocales.some(l => l.locale === locale)) {
    return {
      ...messages[locale],
      resources: getResourcesMessages(locale)
    };
  } else {
    return {
      ...messages[fallbackLocale],
      resources: getResourcesMessages(fallbackLocale)
    };
  }
};

const i18nProvider = polyglotI18nProvider(getMessages, resolveBrowserLocale(fallbackLocale), availableLocales);

export default i18nProvider;
