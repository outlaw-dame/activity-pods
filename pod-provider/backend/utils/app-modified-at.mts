/**
 * Has an application changed since the Pod stored its copy?
 *
 * app-status compares the stored copy's dc:modified with the app's current one. The triplestore keeps an
 * xsd:dateTime as a value, not as the text it was given: Oxigraph reads "2026-12-19T12:30:00.000Z" back as
 * "2026-12-19T12:30:00Z". A text comparison then reports an upgrade for every app whose date carries
 * milliseconds or an offset, forever, since storing the app again changes nothing. So two dates that name the
 * same instant are the same. Anything that is not a date is compared as text, as before.
 */

type ModifiedValue = unknown;

function lexical(value: ModifiedValue): string | undefined {
  if (Array.isArray(value)) return value.length === 1 ? lexical(value[0]) : undefined;
  if (typeof value === 'string') return value.trim();
  if (value && typeof value === 'object' && typeof (value as { '@value'?: unknown })['@value'] === 'string') {
    return ((value as { '@value': string })['@value']).trim();
  }
  return undefined;
}

// An xsd:dateTime with a time zone: the only form two Pods or apps can compare as one instant.
const DATE_TIME = /^-?\d{4,}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function instant(text: string): number | undefined {
  if (!DATE_TIME.test(text)) return undefined;
  const time = Date.parse(text);
  return Number.isFinite(time) ? time : undefined;
}

export function appModifiedSince(stored: ModifiedValue, current: ModifiedValue): boolean {
  const storedText = lexical(stored);
  const currentText = lexical(current);
  if (storedText === undefined || currentText === undefined) {
    // Not one readable value on each side: keep the loose comparison this replaces (both missing is no
    // change, one missing is a change).
    // eslint-disable-next-line eqeqeq
    return stored != current;
  }
  if (storedText === currentText) return false;
  const storedTime = instant(storedText);
  const currentTime = instant(currentText);
  if (storedTime !== undefined && currentTime !== undefined) return storedTime !== currentTime;
  return true;
}
