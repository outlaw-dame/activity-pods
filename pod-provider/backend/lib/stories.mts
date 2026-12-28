/**
 * Stories: what a story is, and its form on each network. The API and the clock are in services/stories.service.mts.
 *
 * A story is one picture or video that others can see for 24 hours. The author's Pod holds it, private to them, and
 * sends it to both networks, each in the form that apps there already read:
 *  - ActivityPub: Pixelfed's. The followers' servers get an `Add` of a `Story` whose address and key are a bearcap;
 *    they fetch the story with the key, copy its picture, and drop both on `Delete` or when it expires.
 *  - ATProto: a public record in Spark's format (so.sprk.story.post) and, for a picture without a warning, one in
 *    Flashes' (blue.flashes.story.post), which Skeets and Presently read too. Both point to the same blob.
 * All of them share one id: the record key on ATProto (a TID) is the last part of the story's address on the Pod.
 *
 * Neither Pixelfed's form nor Flashes' has a place for a warning, so a story with one goes to neither.
 */
import crypto from 'node:crypto';

export const STORY_OBJECTS_SERVICE = 'stories.objects';
export const STORY_OBJECTS_PATH = '/stories';
export const STORY_TYPE = 'apods:Story';
export const SPARK_STORY = 'so.sprk.story.post';
export const FLASHES_STORY = 'blue.flashes.story.post';

export const STORY_LIFETIME_MS = 24 * 60 * 60 * 1000;
/** Pixelfed takes a picture of exactly this size and no other. */
export const STORY_WIDTH = 1080;
export const STORY_HEIGHT = 1920;
/** What every app that shows stories takes. */
export const MAX_PICTURE_BYTES = 1_000_000;
export const MAX_VIDEO_SECONDS = 60;
/** Pixelfed's default limit for a file (15000 KB). */
export const PIXELFED_MAX_BYTES = 15_000 * 1024;
export const PICTURE_SECONDS = 5;
export const MAX_TEXT = 500;
export const MAX_ALT = 1000;
const MAX_TAPPABLE = 8;

/** The kinds of warning a story can carry, as ATProto names them (com.atproto.label.defs#selfLabels). */
export const STORY_WARNINGS = ['nudity', 'sexual', 'graphic-media'] as const;
export type StoryWarning = (typeof STORY_WARNINGS)[number];

export interface AtBlob {
  $type: 'blob';
  ref: { $link: string };
  mimeType: string;
  size: number;
}

export interface Story {
  /** The ATProto record key, and the last part of `uri`. */
  id: string;
  uri: string;
  author: string;
  /** The author's ATProto identity; not kept on their private copy. */
  did?: string;
  type: 'image' | 'video';
  /** The author's own file, private to them. */
  file: string;
  alt: string;
  /** The words on the picture, as the app drew them. */
  text: string;
  warning: StoryWarning | null;
  seconds: number;
  width: number;
  height: number;
  createdAt: string;
  expiresAt: string;
}

export type StoryInput = Pick<Story, 'type' | 'alt' | 'text' | 'warning' | 'seconds' | 'width' | 'height'>;

export type Checked<T> = { ok: true; value: T } | { ok: false; reason: string };

const characters = (value: string) => [...value].length;
/** Text as people type it: no control characters but line breaks. */
const cleanText = (value: unknown): string =>
  typeof value === 'string'
    ? value
        .replace(/\r\n?/gu, '\n')
        // eslint-disable-next-line no-control-regex -- they are what is taken out
        .replace(/[\u0000-\u0009\u000b-\u001f\u007f]/gu, ' ')
        .trim()
    : '';
const wholeBetween = (value: unknown, min: number, max: number): number | null =>
  typeof value === 'number' && Number.isFinite(value) && Math.ceil(value) >= min && Math.ceil(value) <= max
    ? Math.ceil(value)
    : null;

/** A story as an app sends it, without its file: { type, alt, text?, warning?, seconds, width, height }. */
export function checkStory(input: Record<string, unknown>): Checked<StoryInput> {
  const type = input.type === 'image' || input.type === 'video' ? input.type : null;
  if (!type) return { ok: false, reason: 'type must be image or video' };
  const alt = cleanText(input.alt);
  if (!alt) return { ok: false, reason: 'alt is required: what the picture or video shows' };
  if (characters(alt) > MAX_ALT) return { ok: false, reason: `alt must be at most ${MAX_ALT} characters` };
  const text = cleanText(input.text);
  if (characters(text) > MAX_TEXT) return { ok: false, reason: `text must be at most ${MAX_TEXT} characters` };
  const warning = input.warning === undefined || input.warning === null ? null : (input.warning as StoryWarning);
  if (warning !== null && !STORY_WARNINGS.includes(warning)) {
    return { ok: false, reason: `warning must be one of ${STORY_WARNINGS.join(', ')}` };
  }
  if (type === 'image') {
    return {
      ok: true,
      value: { type, alt, text, warning, seconds: PICTURE_SECONDS, width: STORY_WIDTH, height: STORY_HEIGHT }
    };
  }
  const seconds = wholeBetween(input.seconds, 1, MAX_VIDEO_SECONDS);
  if (!seconds) return { ok: false, reason: `a video must be at most ${MAX_VIDEO_SECONDS} seconds, given as seconds` };
  const width = wholeBetween(input.width, 1, 10_000);
  const height = wholeBetween(input.height, 1, 10_000);
  if (!width || !height) return { ok: false, reason: 'a video needs its width and height' };
  return { ok: true, value: { type, alt, text, warning, seconds, width, height } };
}

const TID_ALPHABET = '234567abcdefghijklmnopqrstuvwxyz';
export const TID = /^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$/u;

/** An ATProto TID: microseconds and a random clock id, which sorts by time. */
export function newTid(now = Date.now(), clockId = crypto.randomInt(1024)): string {
  let value = (BigInt(now) * 1000n + BigInt(crypto.randomInt(1000))) * 1024n + BigInt(clockId);
  let tid = '';
  for (let index = 0; index < 13; index += 1) {
    tid = TID_ALPHABET[Number(value & 31n)] + tid;
    value >>= 5n;
  }
  return tid;
}

/** The size of a JPEG from its frame header, or null when these bytes are not a JPEG. */
export function jpegSize(bytes: Uint8Array): { width: number; height: number } | null {
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let at = 2;
  while (at + 9 < bytes.length) {
    if (bytes[at] !== 0xff) return null;
    const marker = bytes[at + 1]!;
    if (marker === 0xff) {
      at += 1;
      continue;
    }
    // Start of frame: every coding but the three markers in that range that are something else.
    if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
      return { height: view.getUint16(at + 5), width: view.getUint16(at + 7) };
    }
    if (marker === 0xda || marker === 0xd9) return null;
    const length = view.getUint16(at + 2);
    if (length < 2) return null;
    at += 2 + length;
  }
  return null;
}

/** The SHA-256 (hex) in a blob's CID: CIDv1, raw, sha2-256, in base32 as ATProto writes it. */
export function sha256OfCid(cid: unknown): string | null {
  if (typeof cid !== 'string' || !/^b[a-z2-7]{58}$/u.test(cid)) return null;
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of cid.slice(1)) {
    value = (value << 5) | 'abcdefghijklmnopqrstuvwxyz234567'.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
      value &= (1 << bits) - 1;
    }
  }
  const hex = Buffer.from(bytes).toString('hex');
  return hex.startsWith('01551220') && hex.length === 72 ? hex.slice(8) : null;
}

export function isBlob(value: unknown): value is AtBlob {
  const blob = value as Partial<AtBlob> | null;
  return (
    !!blob &&
    typeof blob === 'object' &&
    typeof blob.mimeType === 'string' &&
    typeof blob.size === 'number' &&
    sha256OfCid(blob.ref?.$link) !== null
  );
}

export interface Tappable {
  type: 'hashtag' | 'mention' | 'url';
  content: string;
}

/**
 * The hashtags, fediverse mentions and links in a story's words. The words themselves are drawn on the picture, where
 * nothing can be tapped, so each network that can gets these beside it.
 */
export function tappables(text: string): Tappable[] {
  const found: Tappable[] = [];
  const pattern =
    /(?<url>https:\/\/[^\s<>"']+)|(?<![\p{L}\p{N}_&/])(?:(?<tag>[#＃][\p{L}\p{N}_]{1,64})|(?<mention>@[A-Za-z0-9_.-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}))/gu;
  for (const match of text.matchAll(pattern)) {
    const { url, tag, mention } = match.groups as { url?: string; tag?: string; mention?: string };
    if (url) {
      const content = url.replace(/[.,;:!?)\]]+$/u, '');
      if (content.length <= 250 && URL.canParse(content)) found.push({ type: 'url', content });
    } else if (tag && !/^[\d_]+$/u.test(tag.slice(1))) {
      found.push({ type: 'hashtag', content: `#${tag.slice(1)}` });
    } else if (mention) {
      found.push({ type: 'mention', content: mention.slice(1) });
    }
  }
  const seen = new Set<string>();
  return found
    .filter(({ type, content }) => {
      const key = `${type} ${type === 'url' ? content : content.toLowerCase()}`;
      return !seen.has(key) && !!seen.add(key);
    })
    .slice(0, MAX_TAPPABLE);
}

/** What the picture shows, with the words on it, for someone who can't see it. */
export function describedAlt(story: Pick<Story, 'alt' | 'text'>): string {
  return !story.text || story.alt.includes(story.text) ? story.alt : `${story.alt}\n${story.text}`;
}

export function sparkRecord(story: Story, blob: AtBlob): Record<string, unknown> {
  const alt = describedAlt(story);
  const aspectRatio = { width: story.width, height: story.height };
  return {
    $type: SPARK_STORY,
    media:
      story.type === 'image'
        ? { $type: 'so.sprk.media.image', image: blob, alt, aspectRatio }
        : { $type: 'so.sprk.media.video', video: blob, alt: [...alt].slice(0, MAX_ALT).join(''), aspectRatio },
    ...(story.warning
      ? { labels: { $type: 'com.atproto.label.defs#selfLabels', values: [{ val: story.warning }] } }
      : {}),
    createdAt: story.createdAt
  };
}

/** The story in Flashes' format, or null where that format can't hold it: a video, or a story with a warning. */
export function flashesRecord(story: Story, blob: AtBlob): Record<string, unknown> | null {
  if (story.type !== 'image' || story.warning) return null;
  let text = '';
  const facets: unknown[] = [];
  for (const { type, content } of tappables(story.text)) {
    if (type === 'mention') continue;
    if (text) text += ' ';
    const byteStart = Buffer.byteLength(text);
    text += content;
    facets.push({
      index: { byteStart, byteEnd: Buffer.byteLength(text) },
      features: [
        type === 'hashtag'
          ? { $type: 'app.bsky.richtext.facet#tag', tag: content.slice(1) }
          : { $type: 'app.bsky.richtext.facet#link', uri: content }
      ]
    });
  }
  return {
    $type: FLASHES_STORY,
    image: blob,
    ...(text ? { text, facets } : {}),
    createdAt: story.createdAt,
    expiresInMinutes: STORY_LIFETIME_MS / 60_000
  };
}

const followersOf = (story: Pick<Story, 'author'>) => `${story.author}/followers`;

/** The notice a follower's server gets: where the story is and the key to fetch it with. */
export function addActivity(story: Story, fetchUrl: string, key: string): Record<string, unknown> {
  return {
    '@context': 'https://www.w3.org/ns/activitystreams',
    id: `${story.uri}#add`,
    type: 'Add',
    actor: story.author,
    to: [followersOf(story)],
    published: story.createdAt,
    object: { id: story.uri, type: 'Story', object: `bear:?t=${key}&u=${fetchUrl}` }
  };
}

export function deleteActivity(story: Pick<Story, 'uri' | 'author'>): Record<string, unknown> {
  return {
    '@context': 'https://www.w3.org/ns/activitystreams',
    id: `${story.uri}#delete`,
    type: 'Delete',
    actor: story.author,
    to: [followersOf(story)],
    object: { id: story.uri, type: 'Story' }
  };
}

/** The story itself, as a server that holds its key fetches it. */
export function storyObject(story: Story, media: { url: string; mimeType: string }): Record<string, unknown> {
  // Pixelfed draws these over the picture; low on it, clear of the words and of its own controls.
  const overlays = tappables(story.text).map((item, index) => ({
    ...item,
    x: 0.5,
    y: Number((0.86 - index * 0.05).toFixed(2)),
    color: '#FFFFFF',
    backgroundColor: '#000000'
  }));
  return {
    '@context': 'https://www.w3.org/ns/activitystreams',
    id: story.uri,
    type: 'Story',
    to: [followersOf(story)],
    cc: [],
    attributedTo: story.author,
    published: story.createdAt,
    expiresAt: story.expiresAt,
    duration: story.seconds,
    // Replies and reactions come with a later step; until then a server must not offer them.
    can_reply: false,
    can_react: false,
    attachment: {
      type: story.type === 'image' ? 'Image' : 'Video',
      url: media.url,
      mediaType: media.mimeType,
      name: describedAlt(story)
    },
    ...(overlays.length > 0 ? { overlays } : {})
  };
}

/** Whether Pixelfed can take the story: it has no place for a warning, and a limit on a file's size. */
export function fitsPixelfed(story: Pick<Story, 'warning'>, blob: Pick<AtBlob, 'size'>): boolean {
  return !story.warning && blob.size <= PIXELFED_MAX_BYTES;
}

const APODS_NS = 'http://activitypods.org/ns/core#';
const AS_NS = 'https://www.w3.org/ns/activitystreams#';
const XSD = 'http://www.w3.org/2001/XMLSchema#';

/** The JSON-LD context the author's private copy is written and read with. */
export const STORY_CONTEXT = {
  apods: APODS_NS,
  as: AS_NS,
  type: '@type',
  id: '@id',
  file: { '@id': 'as:attachment', '@type': '@id' },
  kind: 'apods:storyKind',
  alt: 'as:name',
  text: 'as:content',
  warning: 'apods:storyWarning',
  seconds: { '@id': 'apods:storySeconds', '@type': `${XSD}integer` },
  width: { '@id': 'as:width', '@type': `${XSD}integer` },
  height: { '@id': 'as:height', '@type': `${XSD}integer` },
  createdAt: { '@id': 'as:published', '@type': `${XSD}dateTime` },
  expiresAt: { '@id': 'as:endTime', '@type': `${XSD}dateTime` }
};

export function storyResource(story: Story): Record<string, unknown> {
  const { type, file, alt, text, warning, seconds, width, height, createdAt, expiresAt } = story;
  return {
    '@context': STORY_CONTEXT,
    type: STORY_TYPE,
    kind: type,
    ...(text ? { text } : {}),
    ...(warning ? { warning } : {}),
    file,
    alt,
    seconds,
    width,
    height,
    createdAt,
    expiresAt
  };
}

/** A story from its private copy, or null when the resource isn't one. */
export function storyOfResource(resource: Record<string, unknown> | null, author: string): Story | null {
  const uri = resource?.id ?? resource?.['@id'];
  if (!resource || typeof uri !== 'string') return null;
  const id = uri.slice(uri.lastIndexOf('/') + 1);
  const { kind, file, alt, createdAt, expiresAt } = resource;
  if (
    !TID.test(id) ||
    (kind !== 'image' && kind !== 'video') ||
    typeof file !== 'string' ||
    typeof createdAt !== 'string' ||
    typeof expiresAt !== 'string'
  ) {
    return null;
  }
  return {
    id,
    uri,
    author,
    type: kind,
    file,
    alt: typeof alt === 'string' ? alt : '',
    text: typeof resource.text === 'string' ? resource.text : '',
    warning: STORY_WARNINGS.includes(resource.warning as StoryWarning) ? (resource.warning as StoryWarning) : null,
    seconds: Number(resource.seconds) || PICTURE_SECONDS,
    width: Number(resource.width) || STORY_WIDTH,
    height: Number(resource.height) || STORY_HEIGHT,
    createdAt: new Date(createdAt).toISOString(),
    expiresAt: new Date(expiresAt).toISOString()
  };
}

/** The past stories of a Pod, newest first; one more than asked tells whether there is another page. */
export function pastStoriesQuery(containerUri: string, before: string, limit: number): string {
  return `
    SELECT ?story ?createdAt WHERE {
      <${containerUri}> <http://www.w3.org/ns/ldp#contains> ?story .
      ?story a <${APODS_NS}Story> ;
        <${AS_NS}published> ?createdAt ;
        <${AS_NS}endTime> ?expiresAt .
      FILTER(?expiresAt <= "${new Date().toISOString()}"^^<${XSD}dateTime>
        && ?createdAt < "${before}"^^<${XSD}dateTime>)
    }
    ORDER BY DESC(?createdAt)
    LIMIT ${limit + 1}
  `;
}

/** Whether anything on the Pod but this story and the file's own container names the file. */
export function fileUsedElsewhereQuery(fileUri: string, storyUri: string): string {
  return `
    ASK {
      ?subject ?predicate <${fileUri}> .
      FILTER(?subject NOT IN (<${storyUri}>, <${fileUri}>)
        && ?predicate NOT IN (<http://www.w3.org/ns/ldp#contains>, <http://www.w3.org/ns/auth/acl#accessTo>))
    }
  `;
}
