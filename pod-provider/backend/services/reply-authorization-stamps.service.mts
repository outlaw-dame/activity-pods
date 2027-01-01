/**
 * The ReplyAuthorization stamps a Pod's owner has issued (services/reply-authorization.service.mts), kept and served as
 * the quote stamps are (services/quote-authorization-stamps.service.mts): in <pod>/data/reply-authorizations/, each
 * readable by anyone, one per reply and post.
 */
import { authorizationStampsService } from './quote-authorization-stamps.service.mts';
import {
  REPLY_AUTHORIZATION_TYPE,
  REPLY_STAMPS_PATH,
  REPLY_STAMPS_SERVICE,
  replyAuthorizationContext
} from '../lib/reply-authorization.mts';

export const ReplyAuthorizationStampsService = authorizationStampsService({
  name: REPLY_STAMPS_SERVICE,
  path: REPLY_STAMPS_PATH,
  type: { iri: REPLY_AUTHORIZATION_TYPE, compact: 'ReplyAuthorization' },
  context: replyAuthorizationContext
});

// Moleculer's service loader reads the default export.
export default ReplyAuthorizationStampsService;
