/**
 * Hy-MT3, an open translation model (Tencent, Apache 2.0), on llama.cpp's server: what it is asked, and how a long text
 * is cut for it. The requests themselves are in translation.mts; the server is translation-sidecar in
 * mastopod-federation-architecture.
 */

/**
 * Our tag and the name the model knows the language by: the 33 it has had longest, and 20 more that did about as well in
 * our test (Google's WMT24++, five sentences each way). It claims others too, but those are untested, or garbled as
 * Swahili was, so LibreTranslate does the ones it has.
 */
const LANGUAGES: Record<string, string> = {
  ar: 'Arabic',
  bg: 'Bulgarian',
  bn: 'Bengali',
  ca: 'Catalan',
  cs: 'Czech',
  da: 'Danish',
  de: 'German',
  el: 'Greek',
  en: 'English',
  es: 'Spanish',
  et: 'Estonian',
  fa: 'Persian',
  fi: 'Finnish',
  fil: 'Filipino',
  fr: 'French',
  gu: 'Gujarati',
  he: 'Hebrew',
  hi: 'Hindi',
  hr: 'Croatian',
  hu: 'Hungarian',
  id: 'Indonesian',
  is: 'Icelandic',
  it: 'Italian',
  ja: 'Japanese',
  km: 'Khmer',
  kn: 'Kannada',
  ko: 'Korean',
  lt: 'Lithuanian',
  lv: 'Latvian',
  ml: 'Malayalam',
  mr: 'Marathi',
  ms: 'Malay',
  my: 'Burmese',
  nb: 'Norwegian',
  nl: 'Dutch',
  pa: 'Punjabi',
  pl: 'Polish',
  pt: 'Portuguese',
  ro: 'Romanian',
  ru: 'Russian',
  sk: 'Slovak',
  sl: 'Slovenian',
  sr: 'Serbian',
  sv: 'Swedish',
  ta: 'Tamil',
  te: 'Telugu',
  th: 'Thai',
  tr: 'Turkish',
  uk: 'Ukrainian',
  ur: 'Urdu',
  vi: 'Vietnamese',
  'zh-Hans': 'Chinese',
  'zh-Hant': 'Traditional Chinese'
};

export const HYMT_LANGUAGES = Object.entries(LANGUAGES).map(([code, name]) => ({
  code,
  name: code === 'zh-Hans' ? 'Simplified Chinese' : name,
  source: true,
  target: true
}));

/** One character of these scripts is about as much work as three of the others. */
const DENSE =
  /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Thai}\p{Script=Khmer}\p{Script=Myanmar}]/gu;

const DENSE_LANGUAGES = new Set(['ja', 'km', 'ko', 'my', 'th', 'yue', 'zh-Hans', 'zh-Hant']);

/** Whether a translation from or into these scripts is asked for, which LibreTranslate does poorly. */
export const isHardForLibre = (text: string, target: string): boolean =>
  DENSE_LANGUAGES.has(target) || 3 * (text.match(DENSE)?.length ?? 0) > text.length;

/** And a translation into one of these takes two to three times as long as into German. */
const SLOW = new Set(['bn', 'gu', 'hi', 'km', 'kn', 'ml', 'mr', 'my', 'pa', 'ta', 'te']);

/** How much work a text is, in characters of English into German. */
export const workOf = (text: string, target: string): number =>
  SLOW.has(target) ? 3 * text.length : text.length + 2 * (text.match(DENSE)?.length ?? 0);

/** A small model loses its way in a long text, and one that is cut is done by several requests at once. */
const PART_CHARACTERS = 400;

/** How much of a text is PART_CHARACTERS of work, and never half a character. */
function partLength(text: string): number {
  let work = 0;
  let length = 0;
  for (const character of text) {
    work += workOf(character, '');
    if (work > PART_CHARACTERS) break;
    length += character.length;
  }
  return length;
}

/** The text in parts of at most PART_CHARACTERS of work, cut after a line, a sentence or a word. Joined they are the text. */
export function partsOf(text: string): string[] {
  const parts: string[] = [];
  let rest = text;
  for (let length = partLength(rest); length < rest.length; length = partLength(rest)) {
    const most = rest.slice(0, length);
    let cut = most.lastIndexOf('\n') + 1;
    if (!/\S/u.test(most.slice(0, cut))) {
      cut = 0;
      for (const end of most.matchAll(/[.!?…](?=\s)|[。！？]/gu)) cut = end.index + end[0].length;
    }
    if (cut === 0) cut = most.lastIndexOf(' ') + 1;
    // No space anywhere: then between two characters.
    if (cut === 0) cut = length;
    parts.push(rest.slice(0, cut));
    rest = rest.slice(cut);
  }
  return rest ? [...parts, rest] : parts;
}

/** Languages written without spaces between words or sentences. */
const WITHOUT_SPACES = new Set(['ja', 'km', 'lo', 'my', 'th', 'yue', 'zh-Hans', 'zh-Hant']);

/** The translated parts as one text. Where a text without spaces was cut, a language with spaces needs one. */
export function joinParts(parts: string[], translated: string[], target: string): string {
  return translated.reduce((text, next, at) => {
    const spaced = WITHOUT_SPACES.has(target) || /\s$/u.test(text) || /^\s/u.test(next);
    // Cut within a word of a language with spaces, it goes on as it was.
    return text + (!spaced && /[^\x20-\x7e]$/u.test(parts[at - 1] as string) ? ' ' : '') + next;
  });
}

/**
 * The request for one part, in the words of the model's own page. Longer prompts (style, slang, keep this and that)
 * scored worse in our test. The prompt is not kept: it holds a post.
 */
export const hymtRequest = (part: string, target: string) => ({
  messages: [
    {
      role: 'user',
      content: `Translate the following text into ${LANGUAGES[target]}. Note that you should **only output the translated result without any additional explanation**:\n\n${part}`
    }
  ],
  temperature: 0,
  repeat_penalty: 1.05,
  // Enough for any script; what runs on past this is the model repeating itself.
  max_tokens: 200 + part.length * 2,
  cache_prompt: false
});

/** The translation in the server's answer, or null when it has none that is whole. */
export function hymtAnswer(answer: unknown): string | null {
  const choice = (answer as { choices?: { finish_reason?: unknown; message?: { content?: unknown } }[] } | null)
    ?.choices?.[0];
  const text = choice?.message?.content;
  return choice?.finish_reason === 'stop' && typeof text === 'string' && text.trim() ? text.trim() : null;
}

/**
 * Letters outside ASCII belong to an address after one of its separators (/猫, 例え.テスト). Right after an ASCII letter they
 * are the next word of a language written without spaces.
 */
const ADDRESS = /[Hh][Tt][Tt][Pp][Ss]?:\/\/(?:[\x21-\x7e]|(?<=[-/=_.]|\P{ASCII})[\p{L}\p{N}\p{M}])+/gu;

/** The web addresses in a text, without the punctuation of the sentence around them. */
const addressesIn = (text: string): Set<string> =>
  new Set((text.match(ADDRESS) ?? []).map(address => address.replace(/[.,;:!?)\]}'"]+$/u, '')));

/** Whether a translation has the addresses of its text and no others: a changed one would lead somewhere else. */
export function keepsAddresses(text: string, translated: string): boolean {
  const before = addressesIn(text);
  const after = addressesIn(translated);
  return before.size === after.size && [...before].every(address => after.has(address));
}
