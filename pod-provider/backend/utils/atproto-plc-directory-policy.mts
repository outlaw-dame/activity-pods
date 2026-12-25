const DEFAULT_DIRECTORY = 'https://plc.directory';

function normalizeDirectory(value: unknown, env: NodeJS.ProcessEnv): string {
  try {
    if (typeof value !== 'string' || value.trim() !== value || value.length > 2048) throw new Error();
    const url = new URL(value);
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (url.username || url.password || url.search || url.hash || url.pathname !== '/' ||
        (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback && env.NODE_ENV !== 'production'))) {
      throw new Error();
    }
    return url.origin;
  } catch {
    // Configuration errors must not disclose credentials from an invalid URL.
    throw new Error('Invalid PLC directory origin');
  }
}

export function resolvePlcDirectory(env: NodeJS.ProcessEnv = process.env): string {
  const values = [env.APODS_ATPROTO_PLC_DIRECTORY_URL, env.ATPROTO_PLC_DIRECTORY_URL]
    .filter(value => value !== undefined)
    .map(value => normalizeDirectory(value, env));
  if (values.length === 2 && values[0] !== values[1]) {
    throw new Error('PLC submission and verification directory origins disagree');
  }
  return values[0] || DEFAULT_DIRECTORY;
}

/**
 * Real did:plc submission to the PLC directory is on unless APODS_ATPROTO_ENABLE_PLC_SUBMISSION=false (the escape
 * hatch). Any other value than true or false is a configuration error, not a silent default.
 */
export function plcSubmissionEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const value = env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION;
  if (value === undefined || value === '' || value === 'true') return true;
  if (value === 'false') return false;
  throw new Error('Invalid APODS_ATPROTO_ENABLE_PLC_SUBMISSION (expected true or false)');
}

export function allowMockAtprotoIdentity(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.NODE_ENV === 'production' || plcSubmissionEnabled(env)) return false;
  const value = env.APODS_ATPROTO_ALLOW_MOCK_IDENTITY;
  if (value !== undefined && value !== 'true' && value !== 'false') {
    throw new Error('Invalid ATProto mock identity configuration');
  }
  return value === undefined || value === 'true';
}
