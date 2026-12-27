/**
 * How many characters this provider sent for translation today (UTC), for everyone and for one account, in the Redis
 * the other counters use (SEMAPPS_REDIS_CACHE_URL). Characters are taken before a request and given back when the
 * service refused it, so requests at the same moment can't go over a limit together. Without Redis nothing is
 * translated: the paid services charge by the character.
 */
import moleculer from 'moleculer';
import type { InvitationRedis } from './provider-invitations.mts';
import { hashIdentifier } from './user-rate-limit.mts';

const { MoleculerError } = moleculer.Errors;

const KEY_PREFIX = 'apods:translation:';
/** Past the end of the day they count, so a request around midnight still finds its counter. */
const KEEP_SECONDS = 2 * 86_400;

/** KEYS: all, account. ARGV: characters, limit for all, limit for the account (0 is none), seconds to keep. */
const TAKE_SCRIPT = `
local n = tonumber(ARGV[1])
local all = tonumber(redis.call('GET', KEYS[1]) or '0')
local own = tonumber(redis.call('GET', KEYS[2]) or '0')
if tonumber(ARGV[3]) > 0 and own + n > tonumber(ARGV[3]) then return -1 end
if tonumber(ARGV[2]) > 0 and all + n > tonumber(ARGV[2]) then return -2 end
for i = 1, 2 do
  redis.call('INCRBY', KEYS[i], n)
  redis.call('EXPIRE', KEYS[i], ARGV[4])
end
return 1
`;
const GIVE_BACK_SCRIPT = `
for i = 1, 2 do
  if redis.call('EXISTS', KEYS[i]) == 1 then redis.call('DECRBY', KEYS[i], ARGV[1]) end
end
return 1
`;

export interface TranslationUsageOptions {
  redis: () => Promise<InvitationRedis>;
  dailyCharacters: number;
  dailyCharactersPerAccount: number;
  now?: () => Date;
}

/** Takes characters from today's limits, or throws. Answers a function that gives them back. */
export async function takeCharacters(
  webId: string,
  characters: number,
  { redis, dailyCharacters, dailyCharactersPerAccount, now = () => new Date() }: TranslationUsageOptions
): Promise<() => Promise<void>> {
  const day = `${KEY_PREFIX}${now().toISOString().slice(0, 10)}`;
  const keys = [`${day}:all`, `${day}:account:${hashIdentifier(webId)}`] as const;
  let client: InvitationRedis;
  let taken: number;
  try {
    client = await redis();
    taken = Number(
      await client.eval(TAKE_SCRIPT, 2, ...keys, characters, dailyCharacters, dailyCharactersPerAccount, KEEP_SECONDS)
    );
  } catch {
    throw new MoleculerError('Translation is not available right now', 503, 'TRANSLATION_UNAVAILABLE');
  }
  if (taken === -1) {
    throw new MoleculerError('You reached the translation limit for today', 429, 'TRANSLATION_ACCOUNT_LIMIT');
  }
  if (taken !== 1) {
    throw new MoleculerError("This provider's translation limit for today is reached", 503, 'TRANSLATION_PROVIDER_LIMIT');
  }
  return async () => {
    await client.eval(GIVE_BACK_SCRIPT, 2, ...keys, characters).catch(() => undefined);
  };
}
