// Store-neutral names for the triplestore settings, as upstream ActivityPods uses since it moved to Oxigraph. The
// older Fuseki-specific names keep working as aliases, so existing deployments need no change:
//   SEMAPPS_TRIPLESTORE_URL       (alias SEMAPPS_SPARQL_ENDPOINT)
//   SEMAPPS_TRIPLESTORE_USER      (alias SEMAPPS_JENA_USER)
//   SEMAPPS_TRIPLESTORE_PASSWORD  (alias SEMAPPS_JENA_PASSWORD)
// Setting both names of a pair to different values stops the backend at start, rather than silently picking one.
// The one exception: a name set in the real environment outranks the other name when that one only comes from a
// .env* file (as dotenv-flow itself lets the environment win), so setting only the new name works next to a copied
// .env.example or the tracked .env.test. Pass `explicit`, the names set before the .env* files were loaded.

export interface TriplestoreSettings {
  url: string | undefined;
  user: string | undefined;
  password: string | undefined;
}

export interface TriplestoreMirrorSettings {
  url: string;
  user: string;
  password: string | undefined;
  readSample: number;
  copyOnStart: boolean;
  copyConcurrency: number;
  timeoutMs: number;
}

type Env = Readonly<Record<string, string | undefined>>;

export const TRIPLESTORE_SETTINGS = Object.freeze([
  Object.freeze({ key: 'url', name: 'SEMAPPS_TRIPLESTORE_URL', alias: 'SEMAPPS_SPARQL_ENDPOINT' }),
  Object.freeze({ key: 'user', name: 'SEMAPPS_TRIPLESTORE_USER', alias: 'SEMAPPS_JENA_USER' }),
  Object.freeze({ key: 'password', name: 'SEMAPPS_TRIPLESTORE_PASSWORD', alias: 'SEMAPPS_JENA_PASSWORD' })
]);

const isSet = (value: unknown): boolean => value !== undefined && value !== '';

export const resolveTriplestoreSettings = (
  env: Env = process.env,
  { explicit }: { explicit?: { has(name: string): boolean } } = {}
): TriplestoreSettings => {
  const settings = {} as TriplestoreSettings;
  for (const { key, name, alias } of TRIPLESTORE_SETTINGS) {
    let chosen = isSet(env[name]) ? name : alias;
    if (isSet(env[name]) && isSet(env[alias]) && env[name] !== env[alias]) {
      const nameExplicit = !explicit || explicit.has(name);
      const aliasExplicit = !explicit || explicit.has(alias);
      if (nameExplicit === aliasExplicit) {
        throw new Error(
          `${name} and ${alias} are both set, to different values${explicit ? ' in the same place (environment or .env* files)' : ''}: set only ${name}`
        );
      }
      chosen = nameExplicit ? name : alias;
    }
    settings[key] = env[chosen];
  }
  return settings;
};

// Every environment variable that may hold a store's admin password (for checks that must keep it out of a process)
export const TRIPLESTORE_PASSWORD_ENV: readonly string[] = Object.freeze([
  'SEMAPPS_TRIPLESTORE_PASSWORD',
  'SEMAPPS_JENA_PASSWORD',
  'SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD'
]);

// The second store the triplestore mirror copies every Pod to while Pods move from Fuseki to Oxigraph
// (mixins/triplestore-mirror.mts). Off (null) unless SEMAPPS_TRIPLESTORE_MIRROR_URL is set.
//   SEMAPPS_TRIPLESTORE_MIRROR_URL / _USER (default admin) / _PASSWORD (required)
//   SEMAPPS_TRIPLESTORE_MIRROR_READ_SAMPLE       share of reads also run on the mirror and compared (default 0.02)
//   SEMAPPS_TRIPLESTORE_MIRROR_COPY_ON_START     copy every Pod not in sync when the backend starts (default true)
//   SEMAPPS_TRIPLESTORE_MIRROR_COPY_CONCURRENCY  Pods copied at once (default 2)
//   SEMAPPS_TRIPLESTORE_MIRROR_TIMEOUT_MS        per request to the mirror (default 15000)
export const resolveTriplestoreMirrorSettings = (
  env: Env = process.env,
  primaryUrl?: unknown
): TriplestoreMirrorSettings | null => {
  const url = env.SEMAPPS_TRIPLESTORE_MIRROR_URL;
  if (url === undefined || !isSet(url)) return null;
  if (!/^https?:\/\//.test(url)) throw new Error('SEMAPPS_TRIPLESTORE_MIRROR_URL must be an http(s) URL');
  const normalise = (u: unknown): string => String(u || '').replace(/\/+$/, '');
  if (primaryUrl && normalise(url) === normalise(primaryUrl)) {
    throw new Error('SEMAPPS_TRIPLESTORE_MIRROR_URL points at the primary store: the mirror would overwrite it');
  }
  if (!isSet(env.SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD)) {
    throw new Error('SEMAPPS_TRIPLESTORE_MIRROR_URL is set without SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD');
  }
  const number = (
    name: string,
    fallback: number,
    { min, max, integer = false }: { min: number; max: number; integer?: boolean }
  ): number => {
    if (!isSet(env[name])) return fallback;
    const value = Number(env[name]);
    if (!Number.isFinite(value) || value < min || value > max || (integer && !Number.isInteger(value))) {
      throw new Error(`${name} must be ${integer ? 'an integer' : 'a number'} from ${min} to ${max}`);
    }
    return value;
  };
  return {
    url,
    user: isSet(env.SEMAPPS_TRIPLESTORE_MIRROR_USER) ? (env.SEMAPPS_TRIPLESTORE_MIRROR_USER as string) : 'admin',
    password: env.SEMAPPS_TRIPLESTORE_MIRROR_PASSWORD,
    readSample: number('SEMAPPS_TRIPLESTORE_MIRROR_READ_SAMPLE', 0.02, { min: 0, max: 1 }),
    copyOnStart: env.SEMAPPS_TRIPLESTORE_MIRROR_COPY_ON_START !== 'false',
    copyConcurrency: number('SEMAPPS_TRIPLESTORE_MIRROR_COPY_CONCURRENCY', 2, { min: 1, max: 32, integer: true }),
    timeoutMs: number('SEMAPPS_TRIPLESTORE_MIRROR_TIMEOUT_MS', 15000, { min: 1000, max: 600000, integer: true })
  };
};
