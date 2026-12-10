/**
 * Which delivery URL on a pod file the pod may redirect to (or sign).
 *
 * A semapps:File's `url`, `digestMultibase` and `apods:mediaPipeline*`
 * properties sit on the file resource itself, and the owner (or an app with
 * write access) can PUT any of them through LDP. So a stored `url` proves
 * nothing: redirecting to it would make the pod an open redirect, and signing
 * a `private/<name>/` URL copied from someone else's file would hand out a
 * link to their private object.
 *
 * When the media pipeline reports a file's delivery URL through the internal
 * pipeline API (services/internal-media-pipeline-api.service.mts), the pod
 * stores next to it an HMAC over the file URI and that URL, keyed by a
 * pod-only secret. A writer can change the URL but can't produce the HMAC for
 * the new one, and an HMAC copied from another file names that file. The pod
 * redirects only when the HMAC checks out and the URL is on one of the media
 * origins configured for this deployment; otherwise it serves the file
 * itself.
 *
 * Key: POD_MEDIA_BINDING_SECRET, else POD_MEDIA_CAPABILITY_SECRET, else
 * MEDIA_URL_SIGNING_SECRET (32+ characters; separated from their other uses
 * by the context string). Rotating it makes the pod serve files itself until
 * the pipeline reports them again.
 *
 * Origins of our own media:
 *   MEDIA_PUBLIC_ORIGINS                   comma-separated, explicit
 *   MEDIA_OBJECT_PUBLIC_BASE_URL, S3_PUBLIC_BASE_URL, CLOUDFLARE_MEDIA_DOMAIN
 *                                          the pipeline's own public-base settings, when set here too
 *   MEDIA_PRIVATE_BASE_URL                 the pipeline's private-tier base
 */

import { createHmac, timingSafeEqual } from 'crypto';

const BINDING_CONTEXT = 'apods-media-delivery-v1';
const BINDING_PATTERN = /^v1\.([A-Za-z0-9_-]{43})$/;
const MIN_SECRET_LENGTH = 32;
export const BINDING_PROPERTY = 'apods:mediaPipelineUrlBinding';
export const BINDING_KEYS = [
  BINDING_PROPERTY,
  'mediaPipelineUrlBinding',
  'http://activitypods.org/ns/core#mediaPipelineUrlBinding'
];

export const originOf = (value: unknown): string | null => {
  try {
    const parsed = new URL(value as string);
    return /^https?:$/.test(parsed.protocol) ? parsed.origin : null;
  } catch {
    return null;
  }
};

const splitList = (value: unknown): string[] =>
  String(value || '')
    .split(',')
    .map(entry => entry.trim())
    .filter(Boolean);

export interface MediaOrigins {
  publicOrigins: Set<string>;
  privateOrigins: Set<string>;
}

export const readMediaOrigins = (env: NodeJS.ProcessEnv = process.env): MediaOrigins => {
  const explicit = splitList(env.MEDIA_PUBLIC_ORIGINS).map(originOf);
  const derived = [
    env.MEDIA_OBJECT_PUBLIC_BASE_URL,
    env.S3_PUBLIC_BASE_URL,
    env.CLOUDFLARE_MEDIA_DOMAIN ? `https://${String(env.CLOUDFLARE_MEDIA_DOMAIN).trim()}` : ''
  ].map(value => (value ? originOf(String(value).trim()) : null));
  const publicOrigins = new Set([...explicit, ...derived].filter(Boolean) as string[]);

  const privateBase = String(env.MEDIA_PRIVATE_BASE_URL || '').trim();
  // The pipeline puts private objects under MEDIA_PRIVATE_BASE_URL, or under its
  // public base when that is unset.
  const privateOrigins = new Set((privateBase ? [originOf(privateBase)] : [...publicOrigins]).filter(Boolean) as string[]);
  return { publicOrigins, privateOrigins };
};

export const readBindingSecret = (env: NodeJS.ProcessEnv = process.env): string =>
  [env.POD_MEDIA_BINDING_SECRET, env.POD_MEDIA_CAPABILITY_SECRET, env.MEDIA_URL_SIGNING_SECRET].find(
    (value): value is string => typeof value === 'string' && value.length >= MIN_SECRET_LENGTH
  ) || '';

const sign = (secret: string, resourceUri: string, url: string): string =>
  createHmac('sha256', secret).update(`${BINDING_CONTEXT}\n${resourceUri}\n${url}`).digest('base64url');

export const signDeliveryBinding = (resourceUri: unknown, url: unknown, secret: unknown): string | null => {
  if (typeof secret !== 'string' || secret.length < MIN_SECRET_LENGTH) return null;
  if (typeof resourceUri !== 'string' || typeof url !== 'string') return null;
  return `v1.${sign(secret, resourceUri, url)}`;
};

export const verifyDeliveryBinding = (resourceUri: unknown, url: unknown, token: unknown, secret: unknown): boolean => {
  if (typeof secret !== 'string' || secret.length < MIN_SECRET_LENGTH) return false;
  if (typeof resourceUri !== 'string' || typeof url !== 'string') return false;
  const match = BINDING_PATTERN.exec(typeof token === 'string' ? token : '');
  if (!match) return false;
  const expected = Buffer.from(sign(secret, resourceUri, url));
  const provided = Buffer.from(match[1] as string);
  return expected.length === provided.length && timingSafeEqual(expected, provided);
};

export const bindingOf = (file: unknown): string | null => {
  for (const key of BINDING_KEYS) {
    const value = (file as Readonly<Record<string, unknown>> | null | undefined)?.[key];
    const first = Array.isArray(value) ? value[0] : value;
    if (typeof first === 'string') return first;
    if (first && typeof first === 'object' && typeof (first as { '@value'?: unknown })['@value'] === 'string') {
      return (first as { '@value': string })['@value'];
    }
  }
  return null;
};
