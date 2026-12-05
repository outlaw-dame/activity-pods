/**
 * Reads which tracks a container declares, straight from its structure.
 *
 * Mediabunny (1.66.5) only exposes audio and video tracks: an MP4 subtitle
 * track (handler text/sbtl/subt/clcp) or a Matroska/WebM subtitle track
 * (TrackType 17) never becomes an input track, so a copy made with it would
 * silently lose captions. prepareMediaUpload asks this first and keeps the
 * original when the file has a track that the copy can't carry.
 *
 * Only headers and the track tables are read, never the media data.
 */

export type ContainerTrackScan = { ok: true; textTracks: number } | { ok: false };

const MAX_TABLE_BYTES = 64 * 1024 * 1024;
const MAX_ELEMENTS = 10_000;

const read = async (file: Blob, start: number, length: number): Promise<Uint8Array> =>
  new Uint8Array(await file.slice(start, Math.min(file.size, start + length)).arrayBuffer());

const ascii = (bytes: Uint8Array, at: number) => String.fromCharCode(...bytes.subarray(at, at + 4));

const u32 = (bytes: Uint8Array, at: number) =>
  ((bytes[at] << 24) | (bytes[at + 1] << 16) | (bytes[at + 2] << 8) | bytes[at + 3]) >>> 0;

// ── ISO BMFF (MP4, QuickTime) ───────────────────────────────────────────────

const MP4_TEXT_HANDLERS = new Set(['text', 'sbtl', 'subt', 'clcp']);

interface BoxHeader {
  type: string;
  headerSize: number;
  size: number;
}

function boxHeader(bytes: Uint8Array, at: number, end: number): BoxHeader | null {
  if (at + 8 > end) return null;
  let size = u32(bytes, at);
  const type = ascii(bytes, at + 4);
  let headerSize = 8;
  if (size === 1) {
    if (at + 16 > end) return null;
    size = u32(bytes, at + 8) * 2 ** 32 + u32(bytes, at + 12);
    headerSize = 16;
  } else if (size === 0) {
    size = end - at;
  }
  if (size < headerSize || at + size > end) return null;
  return { type, headerSize, size };
}

/** Handler types of every trak in a moov box's bytes, or null when it doesn't parse. */
function mp4Handlers(moov: Uint8Array): string[] | null {
  const handlers: string[] = [];
  let count = 0;
  const walk = (start: number, end: number, parent: string): boolean => {
    let at = start;
    while (at < end) {
      if (++count > MAX_ELEMENTS) return false;
      const box = boxHeader(moov, at, end);
      if (!box) return false;
      const contentStart = at + box.headerSize;
      if (box.type === 'trak' || box.type === 'mdia') {
        if (!walk(contentStart, at + box.size, box.type)) return false;
      } else if (box.type === 'hdlr' && parent === 'mdia') {
        // version+flags (4), pre_defined (4), handler_type (4)
        if (contentStart + 12 > at + box.size) return false;
        handlers.push(ascii(moov, contentStart + 8));
      }
      at += box.size;
    }
    return true;
  };
  return walk(0, moov.length, 'moov') ? handlers : null;
}

async function scanMp4(file: Blob): Promise<ContainerTrackScan> {
  let at = 0;
  for (let i = 0; i < MAX_ELEMENTS && at + 8 <= file.size; i += 1) {
    const head = await read(file, at, 16);
    // Only the header is read here, so the size is checked against the file's end.
    const size = sizeFromHead(head, file.size - at);
    if (size === null) return { ok: false };
    const type = ascii(head, 4);
    if (type === 'moov') {
      const headerSize = u32(head, 0) === 1 ? 16 : 8;
      if (size > MAX_TABLE_BYTES) return { ok: false };
      const moov = await read(file, at + headerSize, size - headerSize);
      const handlers = mp4Handlers(moov);
      if (!handlers) return { ok: false };
      return { ok: true, textTracks: handlers.filter(handler => MP4_TEXT_HANDLERS.has(handler)).length };
    }
    at += size;
  }
  return { ok: false };
}

function sizeFromHead(head: Uint8Array, remaining: number): number | null {
  if (head.length < 8) return null;
  let size = u32(head, 0);
  let headerSize = 8;
  if (size === 1) {
    if (head.length < 16) return null;
    size = u32(head, 8) * 2 ** 32 + u32(head, 12);
    headerSize = 16;
  } else if (size === 0) {
    size = remaining;
  }
  return size >= headerSize && size <= remaining ? size : null;
}

// ── Matroska / WebM ─────────────────────────────────────────────────────────

const EBML_HEADER = 0x1a45dfa3;
const SEGMENT = 0x18538067;
const TRACKS = 0x1654ae6b;
const TRACK_ENTRY = 0xae;
const TRACK_TYPE = 0x83;
const CLUSTER = 0x1f43b675;
const MATROSKA_SUBTITLE = 17;

interface Element {
  id: number;
  /** null when the element's size is unknown */
  size: number | null;
  headerSize: number;
}

function readElement(bytes: Uint8Array, at: number): Element | null {
  const first = bytes[at];
  if (first === undefined || first === 0) return null;
  const idLength = Math.clz32(first) - 23; // 1..4 for a valid ID
  if (idLength < 1 || idLength > 4 || at + idLength > bytes.length) return null;
  let id = 0;
  for (let i = 0; i < idLength; i += 1) id = id * 256 + bytes[at + i];

  const sizeAt = at + idLength;
  const lead = bytes[sizeAt];
  if (lead === undefined || lead === 0) return null;
  const sizeLength = Math.clz32(lead) - 23; // 1..8
  if (sizeLength < 1 || sizeLength > 8 || sizeAt + sizeLength > bytes.length) return null;
  let size = lead & (0xff >> sizeLength);
  let allOnes = size === 0xff >> sizeLength;
  for (let i = 1; i < sizeLength; i += 1) {
    size = size * 256 + bytes[sizeAt + i];
    allOnes &&= bytes[sizeAt + i] === 0xff;
  }
  return { id, size: allOnes ? null : size, headerSize: idLength + sizeLength };
}

function matroskaTrackTypes(tracks: Uint8Array): number[] | null {
  const types: number[] = [];
  let at = 0;
  for (let i = 0; i < MAX_ELEMENTS && at < tracks.length; i += 1) {
    const entry = readElement(tracks, at);
    if (!entry || entry.size === null) return null;
    const start = at + entry.headerSize;
    const end = start + entry.size;
    if (end > tracks.length) return null;
    if (entry.id === TRACK_ENTRY) {
      let inner = start;
      while (inner < end) {
        const child = readElement(tracks, inner);
        if (!child || child.size === null) return null;
        const value = inner + child.headerSize;
        if (value + child.size > end) return null;
        if (child.id === TRACK_TYPE) {
          let type = 0;
          for (let j = 0; j < child.size; j += 1) type = type * 256 + tracks[value + j];
          types.push(type);
        }
        inner = value + child.size;
      }
    }
    at = end;
  }
  return types;
}

async function scanMatroska(file: Blob): Promise<ContainerTrackScan> {
  const head = await read(file, 0, 64);
  const ebml = readElement(head, 0);
  if (!ebml || ebml.id !== EBML_HEADER || ebml.size === null) return { ok: false };
  let at = ebml.headerSize + ebml.size;
  const segmentHead = await read(file, at, 16);
  const segment = readElement(segmentHead, 0);
  if (!segment || segment.id !== SEGMENT) return { ok: false };
  at += segment.headerSize;
  const segmentEnd = segment.size === null ? file.size : Math.min(file.size, at + segment.size);

  // Tracks comes before the first Cluster; stop at a Cluster or an element of unknown size.
  for (let i = 0; i < MAX_ELEMENTS && at < segmentEnd; i += 1) {
    const element = readElement(await read(file, at, 16), 0);
    if (!element || element.size === null || element.id === CLUSTER) return { ok: false };
    if (element.id === TRACKS) {
      if (element.size > MAX_TABLE_BYTES) return { ok: false };
      const types = matroskaTrackTypes(await read(file, at + element.headerSize, element.size));
      if (!types) return { ok: false };
      return { ok: true, textTracks: types.filter(type => type === MATROSKA_SUBTITLE).length };
    }
    at += element.headerSize + element.size;
  }
  return { ok: false };
}

/** Counts subtitle/caption tracks the container declares. */
export async function scanContainerTracks(file: Blob, container: 'mp4' | 'matroska'): Promise<ContainerTrackScan> {
  try {
    return container === 'mp4' ? await scanMp4(file) : await scanMatroska(file);
  } catch {
    return { ok: false };
  }
}
