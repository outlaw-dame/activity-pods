/**
 * The language of a mail. A Pod's actor carries the owner's language (schema:knowsLanguage), which any app may
 * have set to a language this provider has no text for, so a missing one never stops a mail: it falls back to the
 * base language ("es" for "es-MX"), then to English, then to whatever there is.
 */
export type Translations = Record<string, string>;

export function pickTranslation(translations: Translations, locale: unknown): string | undefined {
  // actor.get gives the first language a person knows, or a list of them.
  const wanted = (Array.isArray(locale) ? locale : [locale]).filter((tag): tag is string => typeof tag === 'string');
  const byTag = new Map(Object.entries(translations).map(([tag, text]) => [tag.toLowerCase(), text]));
  for (const tag of wanted) {
    const text = byTag.get(tag.toLowerCase()) ?? byTag.get(tag.toLowerCase().split(/[-_]/)[0]!);
    if (text) return text;
  }
  return byTag.get('en') || Object.values(translations).find(Boolean);
}

/** A moment, written out in a mail's language. Always UTC, and said so: the reader's time zone is not known. */
export function mailDate(at: number | string | Date, locale: string): string {
  const date = new Date(at);
  if (locale === 'en') return date.toUTCString();
  return `${date.toLocaleString(locale, { dateStyle: 'long', timeStyle: 'short', timeZone: 'UTC' })} UTC`;
}

/** The language of the person behind a WebID; `fallback` when it is not set or can't be read. */
export async function mailLanguage(
  ctx: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> },
  webId: string,
  fallback = 'en'
): Promise<unknown> {
  try {
    const actor = (await ctx.call('activitypub.actor.get', { actorUri: webId })) as Record<string, unknown> | null;
    return actor?.['schema:knowsLanguage'] || fallback;
  } catch {
    return fallback;
  }
}
