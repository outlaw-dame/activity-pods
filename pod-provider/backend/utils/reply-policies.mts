type JsonRecord = Record<string, unknown>;

export interface CanReplyState {
  isSet: boolean;
  values: string[];
}

export type ReplyPolicyReason =
  | 'no_policy'
  | 'replies_disabled'
  | 'mentioned_actor'
  | 'public_replies'
  | 'direct_actor_allowed'
  | 'permission_unknown';

export interface ReplyPolicyDescription {
  canReplyIsSet: boolean;
  policyLabel: string;
  requiresApproval: boolean;
  mayReply: boolean;
  reason: ReplyPolicyReason;
  authorityUri: string | null;
}

export interface ValidApproveReplyOptions {
  authorityUri?: string | null;
  replyObjectUri?: string | null;
  inReplyTo?: string | null;
}

export const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const AS_PUBLIC_ALIASES = new Set([AS_PUBLIC, 'as:Public', 'Public']);
const TOOT_NS = 'http://joinmastodon.org/ns#';
export const CAN_REPLY_IRI = `${TOOT_NS}canReply`;
export const REPLY_APPROVAL_IRI = `${TOOT_NS}replyApproval`;
export const APPROVE_REPLY_IRI = `${TOOT_NS}ApproveReply`;
export const REJECT_REPLY_IRI = `${TOOT_NS}RejectReply`;
const REPLY_OBJECT_TYPES = new Set(['Note', 'Article', 'Page']);
const OBJECT_BEARING_TYPES = new Set<unknown>(['Create', 'Update']);

const REPLY_POLICY_CONTEXT = {
  toot: TOOT_NS,
  canReply: 'toot:canReply',
  replyApproval: 'toot:replyApproval',
  ApproveReply: 'toot:ApproveReply',
  RejectReply: 'toot:RejectReply'
};

const toArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : value != null ? [value] : []);

const isObject = (value: unknown): value is JsonRecord =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);

const normalizeIri = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (AS_PUBLIC_ALIASES.has(trimmed)) return AS_PUBLIC;
  return trimmed.startsWith('http') ? trimmed : null;
};

const unique = <V,>(values: V[]): V[] => [...new Set(values.filter(Boolean))];

const hasType = (value: unknown, type: string): boolean => toArray(value).includes(type);

const isReplyControlledObject = (object: unknown): boolean => {
  if (!isObject(object)) return false;
  return [...REPLY_OBJECT_TYPES].some(type => hasType(object.type || object['@type'], type));
};

export const getActivityObject = (activity: unknown): JsonRecord | null => {
  if (!isObject(activity)) return null;
  const type = activity.type || activity['@type'];
  if (OBJECT_BEARING_TYPES.has(type) && isObject(activity.object)) return activity.object;
  return activity;
};

const normalizeEntityIri = (value: unknown): string | null => {
  if (typeof value === 'string') return normalizeIri(value);
  if (isObject(value)) {
    return normalizeIri(value.id || value['@id'] || value.href || value.url);
  }
  return null;
};

export const getReplyObjectUri = (object: unknown): string | null =>
  normalizeEntityIri(object && ((object as JsonRecord).id || (object as JsonRecord)['@id']));

export const getInReplyToUri = (object: unknown): string | null =>
  normalizeEntityIri(object && (object as JsonRecord).inReplyTo);

export const getAuthorityActorUri = (object: unknown): string | null =>
  normalizeEntityIri(object && (object as JsonRecord).attributedTo);

export const getReplyApprovalUri = (object: unknown): string | null => {
  if (!isObject(object)) return null;
  return normalizeEntityIri(object.replyApproval || object[REPLY_APPROVAL_IRI]);
};

export const extractCanReplyState = (object: unknown): CanReplyState => {
  if (!isObject(object)) return { isSet: false, values: [] };

  const raw = Object.prototype.hasOwnProperty.call(object, 'canReply') ? object.canReply : object[CAN_REPLY_IRI];

  if (raw === undefined) return { isSet: false, values: [] };
  if (Array.isArray(raw) && raw.length === 0) return { isSet: true, values: [] };

  const values = unique(
    toArray(raw)
      .map(normalizeEntityIri)
      .filter((iri): iri is string => Boolean(iri))
  );

  return { isSet: true, values };
};

export const extractMentionedActors = (object: unknown): string[] =>
  unique(
    toArray(object && (object as JsonRecord).tag)
      .filter((tag): tag is JsonRecord => isObject(tag) && hasType(tag.type || tag['@type'], 'Mention'))
      .map(tag => normalizeEntityIri(tag.href || tag.id || tag['@id']))
      .filter((iri): iri is string => Boolean(iri))
  );

export const normalizeCanReplyForOutput = (values: string[], isSet: boolean): string | string[] | undefined => {
  if (!isSet) return undefined;
  if (values.length === 0) return [];
  return values.length === 1 ? values[0] : values;
};

const hasReplyPolicyContext = (context: unknown): boolean => {
  if (!context) return false;
  if (Array.isArray(context)) return context.some(hasReplyPolicyContext);
  if (typeof context === 'string') return context === TOOT_NS;
  return isObject(context) && (context.canReply === 'toot:canReply' || context.replyApproval === 'toot:replyApproval');
};

export const ensureReplyPolicyContext = (value: unknown): unknown => {
  if (!value) return ['https://www.w3.org/ns/activitystreams', REPLY_POLICY_CONTEXT];
  if (hasReplyPolicyContext(value)) return value;
  if (typeof value === 'string') return [value, REPLY_POLICY_CONTEXT];
  if (Array.isArray(value)) return [...value, REPLY_POLICY_CONTEXT];
  return [value, REPLY_POLICY_CONTEXT];
};

export const isApproveReplyActivity = (activity: unknown): boolean => {
  if (!isObject(activity)) return false;
  return ([APPROVE_REPLY_IRI, 'ApproveReply', 'toot:ApproveReply'] as unknown[]).includes(
    activity.type || activity['@type']
  );
};

export const isRejectReplyActivity = (activity: unknown): boolean => {
  if (!isObject(activity)) return false;
  return ([REJECT_REPLY_IRI, 'RejectReply', 'toot:RejectReply'] as unknown[]).includes(
    activity.type || activity['@type']
  );
};

export const isReplyObject = (object: unknown): boolean =>
  isReplyControlledObject(object) && Boolean(getInReplyToUri(object));

export const isReplyActivity = (activity: unknown): boolean => {
  const object = getActivityObject(activity);
  return isReplyObject(object);
};

export const isMentionedActor = (object: unknown, actorUri: unknown): boolean =>
  extractMentionedActors(object).includes(actorUri as string);

// Returns the object unchanged, or a copy whose reply policy is normalized.
export const normalizeReplyPolicyObject = <T,>(value: T): T | JsonRecord => {
  if (!isReplyControlledObject(value)) return value;
  const object = value as JsonRecord;

  const canReplyState = extractCanReplyState(object);
  const replyApprovalUri = getReplyApprovalUri(object);
  const hasReplyPolicy = canReplyState.isSet || Boolean(replyApprovalUri);
  if (!hasReplyPolicy) return object;

  const result: JsonRecord = { ...object };
  let changed = false;

  if (canReplyState.isSet) {
    const mergedCanReply =
      canReplyState.values.length > 0 ? unique([...canReplyState.values, ...extractMentionedActors(object)]) : [];
    const normalizedOutput = normalizeCanReplyForOutput(mergedCanReply, true);

    if (
      JSON.stringify(object.canReply) !== JSON.stringify(normalizedOutput) ||
      Object.prototype.hasOwnProperty.call(object, CAN_REPLY_IRI)
    ) {
      result.canReply = normalizedOutput;
      delete result[CAN_REPLY_IRI];
      changed = true;
    }
  }

  if (
    Object.prototype.hasOwnProperty.call(object, 'replyApproval') ||
    Object.prototype.hasOwnProperty.call(object, REPLY_APPROVAL_IRI)
  ) {
    if (replyApprovalUri) {
      if (
        result.replyApproval !== replyApprovalUri ||
        Object.prototype.hasOwnProperty.call(result, REPLY_APPROVAL_IRI)
      ) {
        result.replyApproval = replyApprovalUri;
        delete result[REPLY_APPROVAL_IRI];
        changed = true;
      }
    } else {
      delete result.replyApproval;
      delete result[REPLY_APPROVAL_IRI];
      changed = true;
    }
  }

  const normalizedContext = ensureReplyPolicyContext(result['@context']);
  if (JSON.stringify(normalizedContext) !== JSON.stringify(result['@context'])) {
    result['@context'] = normalizedContext;
    changed = true;
  }

  return changed ? result : value;
};

// Returns the activity unchanged, or a copy of an ApproveReply/RejectReply with plain IRIs and context.
export const normalizeReplyDecisionActivity = <T,>(value: T): T | JsonRecord => {
  if (!isApproveReplyActivity(value) && !isRejectReplyActivity(value)) return value;
  const activity = value as JsonRecord;

  const result: JsonRecord = { ...activity };
  let changed = false;

  const objectUri = normalizeEntityIri(activity.object);
  if (objectUri && activity.object !== objectUri) {
    result.object = objectUri;
    changed = true;
  }

  if (isApproveReplyActivity(activity)) {
    const inReplyToUri = normalizeEntityIri(activity.inReplyTo);
    if (inReplyToUri && activity.inReplyTo !== inReplyToUri) {
      result.inReplyTo = inReplyToUri;
      changed = true;
    }
  }

  const normalizedContext = ensureReplyPolicyContext(result['@context']);
  if (JSON.stringify(normalizedContext) !== JSON.stringify(result['@context'])) {
    result['@context'] = normalizedContext;
    changed = true;
  }

  return changed ? result : value;
};

export const normalizeReplyPolicyActivity = <T,>(activity: T): T | JsonRecord => {
  if (!isObject(activity)) return activity;

  const normalizedDecision = normalizeReplyDecisionActivity(activity);
  if (normalizedDecision !== activity) return normalizedDecision;

  const object = getActivityObject(activity);
  if (!object) return activity;

  const normalizedObject = normalizeReplyPolicyObject(object);
  if (normalizedObject === object) return activity;
  if ((object as unknown) === activity) return normalizedObject;
  return { ...activity, object: normalizedObject };
};

export const buildReplyDecisionRecipients = (
  parentObject: unknown,
  replyActorUri: unknown
): { to: unknown; cc: unknown } => {
  const to = unique([...toArray(parentObject && (parentObject as JsonRecord).to), replyActorUri]);
  const cc = unique(toArray(parentObject && (parentObject as JsonRecord).cc));
  return {
    to: to.length === 1 ? to[0] : to,
    cc: cc.length === 0 ? undefined : cc.length === 1 ? cc[0] : cc
  };
};

export const describeReplyPolicy = (object: unknown, actorUri: string | null = null): ReplyPolicyDescription => {
  const canReplyState = extractCanReplyState(object);
  const authorityUri = getAuthorityActorUri(object);

  if (!canReplyState.isSet) {
    return {
      canReplyIsSet: false,
      policyLabel: 'Replies allowed',
      requiresApproval: false,
      mayReply: true,
      reason: 'no_policy',
      authorityUri
    };
  }

  if (canReplyState.values.length === 0) {
    return {
      canReplyIsSet: true,
      policyLabel: 'Replies disabled',
      requiresApproval: false,
      mayReply: false,
      reason: 'replies_disabled',
      authorityUri
    };
  }

  if (isMentionedActor(object, actorUri || '')) {
    return {
      canReplyIsSet: true,
      policyLabel: 'Only mentioned users can reply',
      requiresApproval: false,
      mayReply: true,
      reason: 'mentioned_actor',
      authorityUri
    };
  }

  if (canReplyState.values.includes(AS_PUBLIC)) {
    return {
      canReplyIsSet: true,
      policyLabel: 'Anyone can reply',
      requiresApproval: false,
      mayReply: true,
      reason: 'public_replies',
      authorityUri
    };
  }

  if (actorUri && canReplyState.values.includes(actorUri)) {
    return {
      canReplyIsSet: true,
      policyLabel: 'Only selected users can reply',
      requiresApproval: true,
      mayReply: true,
      reason: 'direct_actor_allowed',
      authorityUri
    };
  }

  const labels = canReplyState.values
    .filter(uri => uri !== actorUri)
    .map(uri => {
      if (uri.endsWith('/followers')) return 'followers';
      if (uri.endsWith('/following')) return 'people this author follows';
      return 'selected users';
    });

  return {
    canReplyIsSet: true,
    policyLabel: `Only ${unique(labels).join(' and ')} can reply`,
    requiresApproval: true,
    mayReply: false,
    reason: 'permission_unknown',
    authorityUri
  };
};

export const isValidApproveReply = (value: unknown, options: ValidApproveReplyOptions = {}): boolean => {
  if (!isApproveReplyActivity(value)) return false;
  const approval = value as JsonRecord;

  const { authorityUri, replyObjectUri, inReplyTo } = options;
  const approvalActor = normalizeEntityIri(approval.actor);
  const approvalObject = normalizeEntityIri(approval.object);
  const approvalInReplyTo = normalizeEntityIri(approval.inReplyTo);

  if (!approvalActor || !approvalObject || !approvalInReplyTo) return false;
  if (authorityUri && approvalActor !== authorityUri) return false;
  if (replyObjectUri && approvalObject !== replyObjectUri) return false;
  if (inReplyTo && approvalInReplyTo !== inReplyTo) return false;

  return true;
};
