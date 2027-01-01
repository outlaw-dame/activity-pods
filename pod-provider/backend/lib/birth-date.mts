import moleculer from 'moleculer';

const { MoleculerError } = moleculer.Errors;

// The birth date an account holder gives, kept in the owner's Settings on their Pod, and what follows from it: adult
// content needs 18 or over, and a new account 13 or over. It is what the person says, never checked against a document.
//
// The date itself is the owner's alone. An app reads only adultAge (over, under or unknown), and the date never goes to
// the account's ATProto preferences, logs or the audit log.

/** The Settings "preferences" entry that holds it. Apps neither read nor write this entry. */
export const BIRTH_DATE_CATEGORY = 'birth-date-v1';
export const ADULT_AGE = 18;
/** The youngest age an account can be made at. */
export const MINIMUM_AGE = 13;
const OLDEST_AGE = 120;
/** A date once given can be corrected, but not again and again to get past the age check (Bluesky waits as long). */
export const BIRTH_DATE_CHANGE_DELAY_MS = 48 * 60 * 60 * 1000;

/** The refusals the Settings page tells apart. */
export const BIRTH_DATE_REQUIRED = 'BIRTH_DATE_REQUIRED';
export const ADULT_CONTENT_UNDER_AGE = 'ADULT_CONTENT_UNDER_AGE';
export const BIRTH_DATE_CHANGED_RECENTLY = 'BIRTH_DATE_CHANGED_RECENTLY';
export const BIRTH_DATE_OWNER_ONLY = 'BIRTH_DATE_OWNER_ONLY';
/** The refusals the sign-up form tells apart. */
export const SIGNUP_BIRTH_DATE_REQUIRED = 'SIGNUP_BIRTH_DATE_REQUIRED';
export const SIGNUP_UNDER_AGE = 'SIGNUP_UNDER_AGE';

export type AdultAge = 'over' | 'under' | 'unknown';

export interface BirthDateRecord {
  /** YYYY-MM-DD */
  birthDate: string;
  /** When it was given or last changed. */
  givenAt: string;
}

/** The age in full years on `now` (UTC). Someone born on 29 February has their birthday on 1 March in other years. */
export function ageOn(birthDate: string, now: number = Date.now()): number {
  const [year, month, day] = birthDate.split('-').map(Number) as [number, number, number];
  const today = new Date(now);
  const beforeBirthday =
    today.getUTCMonth() + 1 < month || (today.getUTCMonth() + 1 === month && today.getUTCDate() < day);
  return today.getUTCFullYear() - year - (beforeBirthday ? 1 : 0);
}

/** A real calendar date, YYYY-MM-DD, of someone alive: not in the future and not over 120 years ago. Else null. */
export function parseBirthDate(value: unknown, now: number = Date.now()): string | null {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/u.test(value)) return null;
  const time = Date.parse(`${value}T00:00:00.000Z`);
  // Date.parse may roll 2001-02-30 over to March; the date must come back as it was given.
  if (!Number.isFinite(time) || new Date(time).toISOString().slice(0, 10) !== value) return null;
  return time <= now && ageOn(value, now) <= OLDEST_AGE ? value : null;
}

/** The stored entry's value (a JSON string or object); null when there is none or it can't be read. */
export function readBirthDate(raw: unknown, now: number = Date.now()): BirthDateRecord | null {
  let value = raw;
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value);
    } catch {
      return null;
    }
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  const birthDate = parseBirthDate(record.birthDate, now);
  if (!birthDate) return null;
  const given = typeof record.givenAt === 'string' ? Date.parse(record.givenAt) : NaN;
  return { birthDate, givenAt: new Date(Number.isFinite(given) ? given : 0).toISOString() };
}

export function serializeBirthDate(birthDate: string, now: number = Date.now()): string {
  return JSON.stringify({ birthDate, givenAt: new Date(now).toISOString() });
}

/**
 * The birth date a new account is made with. Too young, or not a real date, refuses the sign-up; so does no date where
 * one is `required`. Nothing of a refused sign-up is kept. The refusals never repeat the date.
 */
export function signupBirthDate(value: unknown, required: boolean, now: number = Date.now()): string | null {
  if (!required && (value === undefined || value === null || value === '')) return null;
  const birthDate = parseBirthDate(value, now);
  if (!birthDate) {
    throw new MoleculerError('A birth date is required to sign up', 400, SIGNUP_BIRTH_DATE_REQUIRED, {
      retryable: false
    });
  }
  if (ageOn(birthDate, now) < MINIMUM_AGE) {
    throw new MoleculerError(`People under ${MINIMUM_AGE} can't sign up`, 403, SIGNUP_UNDER_AGE, { retryable: false });
  }
  return birthDate;
}

/** Without a date the age is unknown, and unknown never counts as 18. */
export function adultAgeOf(record: BirthDateRecord | null, now: number = Date.now()): AdultAge {
  if (!record) return 'unknown';
  return ageOn(record.birthDate, now) >= ADULT_AGE ? 'over' : 'under';
}

/** When the date may be changed again, or null when it may be now. */
export function birthDateChangeableAt(record: BirthDateRecord | null, now: number = Date.now()): string | null {
  if (!record) return null;
  const at = Date.parse(record.givenAt) + BIRTH_DATE_CHANGE_DELAY_MS;
  return at > now ? new Date(at).toISOString() : null;
}
