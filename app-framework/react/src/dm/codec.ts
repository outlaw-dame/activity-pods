/**
 * The wire shapes of the W3C SocialCG "MLS in ActivityPub" spec (https://swicg.github.io/activitypub-e2ee/):
 * an MLS message travels as an ActivityStreams object whose `content` is the base64 of the MLS bytes.
 *
 *   { "type": ["Object", "PrivateMessage"], "mediaType": "message/mls", "encoding": "base64", "content": "..." }
 *
 * The limits mirror what the Pod accepts (pod-provider/backend/lib/mls-activitypub.mts), so a device never builds
 * something its own outbox will refuse, and never decodes more than a Pod would have stored.
 */
import { bytesToBase64, decodeMlsMessage, encodeMlsMessage } from 'ts-mls';
import type { MLSMessage } from 'ts-mls';

export const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
export const MLS_CONTEXT = 'https://purl.archive.org/socialweb/mls';
export const MLS_NS = 'https://purl.archive.org/socialweb/mls#';
export const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
export const MLS_MEDIA_TYPE = 'message/mls';
export const MLS_ENCODING = 'base64';
export const MAX_KEY_PACKAGE_BYTES = 16 * 1024;
export const MAX_MESSAGE_BYTES = 1024 * 1024;

export const MLS_MESSAGE_TYPES = ['PrivateMessage', 'PublicMessage', 'Welcome', 'GroupInfo'] as const;
export type MlsMessageType = (typeof MLS_MESSAGE_TYPES)[number];
export type MlsObjectType = MlsMessageType | 'KeyPackage';

export type ApObject = Record<string, unknown>;

const WIREFORMAT_TYPE: Record<string, MlsObjectType> = {
  mls_private_message: 'PrivateMessage',
  mls_public_message: 'PublicMessage',
  mls_welcome: 'Welcome',
  mls_group_info: 'GroupInfo',
  mls_key_package: 'KeyPackage'
};
const SHORT_NAMES = new Set<string>([...MLS_MESSAGE_TYPES, 'KeyPackage']);
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export class MlsCodecError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MlsCodecError';
  }
}

export { bytesToBase64 };

export function base64ToBytes(value: string): Uint8Array {
  const compact = value.replace(/\s+/g, '');
  if (!BASE64_RE.test(compact)) throw new MlsCodecError('content is not base64');
  const binary = atob(compact);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

/** base64url without padding, for keys (group ids, KeyPackage refs) that end up in URNs and store keys. */
export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** The type names of an object, with mls:, as: and full IRIs reduced to the short names the spec uses. */
export function typesOf(value: unknown): string[] {
  if (!value || typeof value !== 'object') return [];
  const raw = (value as ApObject).type ?? (value as ApObject)['@type'];
  const list = Array.isArray(raw) ? raw : raw === undefined ? [] : [raw];
  return list
    .filter((t): t is string => typeof t === 'string')
    .map(t => {
      if (t.startsWith(MLS_NS)) return t.slice(MLS_NS.length);
      if (t.startsWith('mls:')) return t.slice(4);
      if (t.startsWith(`${AS_CONTEXT}#`)) return t.slice(AS_CONTEXT.length + 1);
      if (t.startsWith('as:')) return t.slice(3);
      return t;
    });
}

export function mlsTypeOf(value: unknown): MlsObjectType | null {
  const found = typesOf(value).filter(t => SHORT_NAMES.has(t));
  return found.length === 1 ? (found[0] as MlsObjectType) : null;
}

export function idOf(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') {
    const id = (value as ApObject).id ?? (value as ApObject)['@id'];
    if (typeof id === 'string') return id;
  }
  return null;
}

export function isHttpsUri(value: unknown): boolean {
  if (typeof value !== 'string' || value.length > 2048) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password;
  } catch {
    return false;
  }
}

/** An MLS message as the AP object that carries it. `extra` adds properties such as attributedTo or ciphersuite. */
export function toApObject(message: MLSMessage, extra: ApObject = {}): ApObject {
  const type = WIREFORMAT_TYPE[message.wireformat];
  if (!type) throw new MlsCodecError(`no AP type for ${message.wireformat}`);
  const bytes = encodeMlsMessage(message);
  const max = type === 'KeyPackage' ? MAX_KEY_PACKAGE_BYTES : MAX_MESSAGE_BYTES;
  if (bytes.length > max) throw new MlsCodecError(`${type} is ${bytes.length} bytes, over ${max}`);
  return {
    ...extra,
    type: ['Object', type],
    mediaType: MLS_MEDIA_TYPE,
    encoding: MLS_ENCODING,
    content: bytesToBase64(bytes)
  };
}

/**
 * The MLS message an AP object carries. Refuses anything that is not exactly one MLS object of the expected type,
 * with the spec's media type and encoding, within the size the Pod allows, and whose bytes decode whole to the
 * wire format its type names (a Welcome labelled PrivateMessage is refused).
 */
export function fromApObject(object: unknown, expected?: MlsObjectType): MLSMessage {
  const type = mlsTypeOf(object);
  if (!type) throw new MlsCodecError('not an MLS object');
  if (expected && type !== expected) throw new MlsCodecError(`expected ${expected}, got ${type}`);
  const o = object as ApObject;
  if (o.mediaType !== MLS_MEDIA_TYPE) throw new MlsCodecError('mediaType is not message/mls');
  if (o.encoding !== undefined && o.encoding !== MLS_ENCODING) throw new MlsCodecError('encoding is not base64');
  if (typeof o.content !== 'string') throw new MlsCodecError('content is missing');
  const max = type === 'KeyPackage' ? MAX_KEY_PACKAGE_BYTES : MAX_MESSAGE_BYTES;
  // base64 is 4 characters per 3 bytes: refuse oversize content before decoding it.
  if (o.content.length > Math.ceil(max / 3) * 4 + 64) throw new MlsCodecError(`${type} is over ${max} bytes`);
  const bytes = base64ToBytes(o.content);
  if (bytes.length > max) throw new MlsCodecError(`${type} is over ${max} bytes`);
  let decoded: [MLSMessage, number] | undefined;
  try {
    decoded = decodeMlsMessage(bytes, 0);
  } catch {
    decoded = undefined;
  }
  if (!decoded) throw new MlsCodecError('content is not an MLS message');
  if (decoded[1] !== bytes.length) throw new MlsCodecError('content has trailing bytes');
  if (WIREFORMAT_TYPE[decoded[0].wireformat] !== type) {
    throw new MlsCodecError(`content is ${decoded[0].wireformat}, not ${type}`);
  }
  return decoded[0];
}
