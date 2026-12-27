/**
 * The language to show for a language tag: the same one, or the base language ("es" for "es-MX").
 * Null when it is not offered here: another app may have saved a language this provider has no texts for.
 */
export const matchLocale = (tag: unknown, available: { locale: string }[]): string | null => {
  if (typeof tag !== 'string' || !tag) return null;
  const wanted = tag.toLowerCase();
  const base = wanted.split(/[-_]/)[0];
  const found =
    available.find(({ locale }) => locale.toLowerCase() === wanted) ||
    available.find(({ locale }) => locale.toLowerCase() === base);
  return found ? found.locale : null;
};
