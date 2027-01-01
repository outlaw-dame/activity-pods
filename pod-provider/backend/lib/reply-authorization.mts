// GoToSocial's reply authorizations (docs.gotosocial.org, federation, interaction controls): what the ReplyRequest
// handler (services/reply-authorization.service.mts), the container that keeps the stamps
// (services/reply-authorization-stamps.service.mts) and the check of a received reply share.
//
// A stamp is the ReplyAuthorization a post's author issues for one reply to it. It is the quote stamp of
// lib/quote-authorization.mts for replies: the same two properties, under another type.

import { idOf, isObject, listOf, sameIri } from './actor-binding.mts';
import {
  AS_CONTEXT,
  GTS,
  INTERACTING_OBJECT,
  INTERACTION_TARGET,
  authorsOf,
  iriOf,
  valueOf
} from './quote-authorization.mts';

export const REPLY_REQUEST_TYPE = `${GTS}ReplyRequest`;
export const REPLY_AUTHORIZATION_TYPE = `${GTS}ReplyAuthorization`;

export const REPLY_AUTHORIZATION_CONTEXT = Object.freeze([
  AS_CONTEXT,
  Object.freeze({
    gts: GTS,
    ReplyRequest: 'gts:ReplyRequest',
    ReplyAuthorization: 'gts:ReplyAuthorization',
    interactingObject: Object.freeze({ '@id': 'gts:interactingObject', '@type': '@id' }),
    interactionTarget: Object.freeze({ '@id': 'gts:interactionTarget', '@type': '@id' })
  })
] as const);

/** A copy of REPLY_AUTHORIZATION_CONTEXT, for a resource or a call that may change what it is given. */
export const replyAuthorizationContext = (): [string, Record<string, unknown>] =>
  JSON.parse(JSON.stringify(REPLY_AUTHORIZATION_CONTEXT));

export const REPLY_STAMPS_SERVICE = 'reply-authorization-stamps';
export const REPLY_STAMPS_PATH = '/reply-authorizations';

const hasType = (value: unknown, compact: string, full: string): boolean =>
  listOf(value).some(type => type === compact || type === `gts:${compact}` || type === full);

export const isReplyRequestType = (type: unknown): boolean => hasType(type, 'ReplyRequest', REPLY_REQUEST_TYPE);

/** Where a reply says its approval is. */
export const replyAuthorizationUriOf = (reply: unknown): string | null =>
  iriOf(listOf(valueOf(reply, ['replyAuthorization', 'gts:replyAuthorization', `${GTS}replyAuthorization`]))[0]);

/** True when the document is the approval, by `authorUri`, of this very reply to this very post. */
export function isReplyAuthorizationFor(
  document: unknown,
  {
    authorizationUri,
    authorUri,
    replyUri,
    postNames
  }: { authorizationUri: string; authorUri: string; replyUri: string; postNames: string[] }
): boolean {
  if (!isObject(document) || !sameIri(idOf(document), authorizationUri)) return false;
  if (!hasType(document.type ?? document['@type'], 'ReplyAuthorization', REPLY_AUTHORIZATION_TYPE)) return false;
  const authors = authorsOf(document);
  if (authors.length === 0 || !authors.every(author => sameIri(author, authorUri))) return false;
  const interacting = iriOf(
    listOf(valueOf(document, ['interactingObject', 'gts:interactingObject', INTERACTING_OBJECT]))[0]
  );
  const target = iriOf(
    listOf(valueOf(document, ['interactionTarget', 'gts:interactionTarget', INTERACTION_TARGET]))[0]
  );
  return sameIri(interacting, replyUri) && postNames.some(name => sameIri(target, name));
}
