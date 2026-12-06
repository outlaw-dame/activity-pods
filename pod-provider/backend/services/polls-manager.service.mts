import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { AS_PUBLIC } from '../utils/search-consent.mts';
import { normalizePollActivity, getActivityObject, isQuestion, isVoteNote } from '../utils/polls.mts';

/** An activity or an object, as the handlers read it. */
type ApObject = Record<string, unknown>;
/** An object whose id the handlers read. */
interface IdHolder {
  id: string;
}
/** A poll option, as a Question names it. */
interface PollOptionObject {
  name: string;
  replies?: { totalItems: unknown };
}
/** A poll option and its vote count. */
interface PollOptionState {
  name: string;
  totalItems: number;
}
/** What the service keeps about a poll. */
interface PollState {
  pollId: string;
  author: string;
  mode: 'anyOf' | 'oneOf';
  options: PollOptionState[];
  endTime: string | null;
  audience: string[];
  audiencePublic: boolean;
  to: string[];
  cc: string[];
  voteIds: Set<string>;
  voterChoices: Map<string, Set<string>>;
  voters: Set<string>;
  updatedAt: string;
}
/** A vote, as extractVote reads it from a Note. */
interface Vote {
  voteId: string;
  pollId: string;
  optionName: string;
  attributedTo: string | null;
}
/** The parts of a Moleculer Context the event handler, the actions and the methods use. */
interface PollsManagerContext {
  params: { activity?: unknown; voterActorUri?: string };
  call: <T = unknown>(action: string, params: object) => Promise<T>;
}
/** The parts of the service the lifecycle handler, the event handler, the actions and the methods use. */
interface PollsManagerServiceThis {
  pollStateById: Map<string, PollState>;
  logger: { warn: (message: string, detail: Record<string, unknown>) => void };
  registerPollFromActivity: (ctx: PollsManagerContext, activity: unknown) => Promise<Record<string, unknown>>;
  extractVote: (activity: unknown) => Vote | null;
  evaluateVote: (
    ctx: PollsManagerContext,
    poll: PollState,
    vote: Vote,
    voterActorUri: string
  ) => Promise<{ accepted: boolean; reason: string | null }>;
  isActorAllowedByAudience: (ctx: PollsManagerContext, poll: PollState, actorUri: string) => Promise<boolean>;
  queryAudienceMembershipBatch: (
    ctx: PollsManagerContext,
    poll: PollState,
    actorUri: string,
    dataset: string | undefined,
    collectionUris: string[]
  ) => Promise<boolean>;
  looksLikeCollectionUri: (value: unknown) => boolean;
  extractAudience: (question: ApObject, activity: ApObject) => string[];
  buildPollUpdateActivity: (poll: PollState) => ApObject;
  publishPollUpdate: (ctx: PollsManagerContext, poll: PollState, activity: ApObject) => Promise<void>;
}

const AUDIENCE_MEMBERSHIP_MAX_ITEMS = 500;
const AUDIENCE_MEMBERSHIP_VALUES_MAX_CHARS = 64 * 1024;
const MAX_HTTP_URI_LENGTH = 4096;
// eslint-disable-next-line no-control-regex -- Deliberately match individual control or ignorable code points at this input boundary.
const INVALID_SPARQL_IRIREF_CHARS = /[\u0000-\u0020<>"{}|^`\\]/u;

const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : value == null ? [] : [value]);

const normalizeActorUri = (value: unknown) => {
  if (typeof value === 'string' && value.trim()) return value.trim();
  if (value && typeof value === 'object' && typeof (value as IdHolder).id === 'string' && (value as IdHolder).id.trim())
    return (value as IdHolder).id.trim();
  return null;
};

const normalizeId = (value: unknown) => {
  if (typeof value !== 'string') return null;
  const normalized = value.trim();
  return normalized.length > 0 ? normalized : null;
};

const normalizeDate = (value: unknown) => {
  if (typeof value !== 'string') return null;
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString();
};

const validateHttpIriRef = (value: unknown) => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > MAX_HTTP_URI_LENGTH || INVALID_SPARQL_IRIREF_CHARS.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) return null;
    // Preserve the exact RDF IRI supplied by ActivityPub. URL.toString() can
    // canonicalize it (for example by adding a trailing slash), which would
    // change the identity checked by SemApps collection.includes.
    return trimmed;
  } catch {
    return null;
  }
};

const chunkAudienceCollections = (collectionUris: string[]) => {
  const batches: string[][] = [];
  let batch: string[] = [];
  let renderedChars = 0;

  for (const collectionUri of collectionUris) {
    const renderedLength = collectionUri.length + 3;
    if (
      batch.length > 0 &&
      (batch.length >= AUDIENCE_MEMBERSHIP_MAX_ITEMS ||
        renderedChars + renderedLength > AUDIENCE_MEMBERSHIP_VALUES_MAX_CHARS)
    ) {
      batches.push(batch);
      batch = [];
      renderedChars = 0;
    }
    batch.push(collectionUri);
    renderedChars += renderedLength;
  }
  if (batch.length > 0) batches.push(batch);
  return batches;
};

export const PollsManagerService = {
  name: 'polls-manager',
  dependencies: ['triplestore'],

  created(this: PollsManagerServiceThis) {
    this.pollStateById = new Map();
  },

  events: {
    'activitypub.outbox.posted': {
      async handler(this: PollsManagerServiceThis, ctx: PollsManagerContext) {
        const { activity } = ctx.params || {};
        await this.registerPollFromActivity(ctx, activity);
      }
    }
  },

  actions: {
    precheckInboundVote: {
      params: {
        activity: { type: 'object' },
        voterActorUri: { type: 'string', optional: true }
      },
      async handler(this: PollsManagerServiceThis, ctx: PollsManagerContext) {
        const normalizedActivity = normalizePollActivity(ctx.params.activity);
        const vote = this.extractVote(normalizedActivity);
        if (!vote) return { accepted: true, reason: null, isVote: false };

        const voterActorUri = normalizeActorUri(ctx.params.voterActorUri) || vote.attributedTo;
        if (!voterActorUri) return { accepted: false, reason: 'missing_voter_actor', isVote: true };

        const poll = this.pollStateById.get(vote.pollId);
        if (!poll) return { accepted: false, reason: 'poll_not_found', isVote: true };

        const verdict = await this.evaluateVote(ctx, poll, vote, voterActorUri);
        return { accepted: verdict.accepted, reason: verdict.reason, isVote: true };
      }
    },

    commitInboundVote: {
      params: {
        activity: { type: 'object' },
        voterActorUri: { type: 'string', optional: true }
      },
      async handler(this: PollsManagerServiceThis, ctx: PollsManagerContext) {
        const normalizedActivity = normalizePollActivity(ctx.params.activity);
        const vote = this.extractVote(normalizedActivity);
        if (!vote) return { accepted: false, reason: 'not_vote', isVote: false };

        const voterActorUri = normalizeActorUri(ctx.params.voterActorUri) || vote.attributedTo;
        if (!voterActorUri) return { accepted: false, reason: 'missing_voter_actor', isVote: true };

        const poll = this.pollStateById.get(vote.pollId);
        if (!poll) return { accepted: false, reason: 'poll_not_found', isVote: true };

        const verdict = await this.evaluateVote(ctx, poll, vote, voterActorUri);
        if (!verdict.accepted) return { accepted: false, reason: verdict.reason, isVote: true };

        const option = poll.options.find(entry => entry.name === vote.optionName);
        if (!option) return { accepted: false, reason: 'option_not_found', isVote: true };

        option.totalItems += 1;
        poll.voteIds.add(vote.voteId);
        if (!poll.voterChoices.has(voterActorUri)) poll.voterChoices.set(voterActorUri, new Set());
        poll.voterChoices.get(voterActorUri)!.add(vote.optionName);
        poll.voters.add(voterActorUri);
        poll.updatedAt = new Date().toISOString();

        const updateActivity = this.buildPollUpdateActivity(poll);
        await this.publishPollUpdate(ctx, poll, updateActivity);
        return { accepted: true, reason: null, isVote: true, updateActivityId: updateActivity.id || null };
      }
    },

    registerOutboundPoll: {
      params: { activity: { type: 'object' } },
      async handler(this: PollsManagerServiceThis, ctx: PollsManagerContext) {
        const normalized = normalizePollActivity(ctx.params.activity);
        return this.registerPollFromActivity(ctx, normalized);
      }
    }
  },

  methods: {
    async registerPollFromActivity(this: PollsManagerServiceThis, ctx: PollsManagerContext, activity: unknown) {
      if (!activity || typeof activity !== 'object') return { registered: false, reason: 'invalid_activity' };

      const normalized = normalizePollActivity(activity) as ApObject;
      const object = getActivityObject(normalized) as ApObject | null;
      if (!object || !isQuestion(object)) return { registered: false, reason: 'not_question' };

      const pollId = normalizeId(object.id);
      const author = normalizeActorUri(object.attributedTo || normalized.actor);
      if (!pollId || !author) return { registered: false, reason: 'missing_poll_identity' };

      const mode = Array.isArray(object.anyOf) ? 'anyOf' : Array.isArray(object.oneOf) ? 'oneOf' : null;
      const optionsSource = mode === 'anyOf' ? object.anyOf : mode === 'oneOf' ? object.oneOf : [];
      const options = (
        asArray(optionsSource).filter(
          option => option && typeof option === 'object' && typeof (option as PollOptionObject).name === 'string'
        ) as PollOptionObject[]
      )
        .map(option => ({
          name: option.name.trim(),
          totalItems: Number(option.replies?.totalItems) >= 0 ? Math.floor(Number(option.replies!.totalItems)) : 0
        }))
        .filter(option => option.name.length > 0);

      if (!mode || options.length === 0) return { registered: false, reason: 'invalid_poll_shape' };

      const previous = this.pollStateById.get(pollId);
      const nextOptionNames = options.map(option => option.name);
      const modeChanged = previous && previous.mode !== mode;
      const optionNamesChanged =
        previous &&
        JSON.stringify(previous.options.map((o: PollOptionState) => o.name)) !== JSON.stringify(nextOptionNames);
      const shouldResetVotes = Boolean(modeChanged || optionNamesChanged);
      const audience = this.extractAudience(object, normalized);
      const endTime = normalizeDate(object.endTime || object.closed);

      const state: PollState = {
        pollId,
        author,
        mode,
        options: options.map(option => ({ ...option })),
        endTime,
        audience,
        audiencePublic: audience.includes(AS_PUBLIC),
        to: asArray(object.to).filter((value): value is string => typeof value === 'string'),
        cc: asArray(object.cc).filter((value): value is string => typeof value === 'string'),
        voteIds: shouldResetVotes || !previous ? new Set() : previous.voteIds,
        voterChoices: shouldResetVotes || !previous ? new Map() : previous.voterChoices,
        voters: shouldResetVotes || !previous ? new Set() : previous.voters,
        updatedAt: normalizeDate(object.updated) || new Date().toISOString()
      };

      if (!shouldResetVotes && previous) {
        const optionCountByName = new Map(state.options.map(option => [option.name, option]));
        for (const oldOption of previous.options) {
          const next = optionCountByName.get(oldOption.name);
          if (next) next.totalItems = oldOption.totalItems;
        }
      }

      this.pollStateById.set(pollId, state);
      return { registered: true, pollId, resetVotes: shouldResetVotes };
    },

    extractVote(activity: unknown) {
      if (!activity || typeof activity !== 'object') return null;
      const object = getActivityObject(activity) as ApObject | null;
      if (!object || !isVoteNote(object)) return null;

      const voteId = normalizeId(object.id);
      const pollId = normalizeId(object.inReplyTo);
      const optionName = typeof object.name === 'string' ? object.name.trim() : '';
      const attributedTo = normalizeActorUri(object.attributedTo || (activity as ApObject).actor);
      if (!voteId || !pollId || !optionName) return null;
      return { voteId, pollId, optionName, attributedTo };
    },

    async evaluateVote(
      this: PollsManagerServiceThis,
      ctx: PollsManagerContext,
      poll: PollState,
      vote: Vote,
      voterActorUri: string
    ) {
      if (!poll || !vote) return { accepted: false, reason: 'invalid_vote' };
      if (poll.voteIds.has(vote.voteId)) return { accepted: false, reason: 'duplicate_vote_id' };

      if (!poll.audiencePublic && voterActorUri !== poll.author) {
        const hasPermission = await this.isActorAllowedByAudience(ctx, poll, voterActorUri);
        if (!hasPermission) return { accepted: false, reason: 'permission_denied' };
      }

      if (poll.endTime) {
        const end = new Date(poll.endTime).getTime();
        if (Number.isFinite(end) && Date.now() > end) return { accepted: false, reason: 'poll_closed' };
      }

      const option = poll.options.find(entry => entry.name === vote.optionName);
      if (!option) return { accepted: false, reason: 'option_not_found' };

      const voterChoices = poll.voterChoices.get(voterActorUri) || new Set<string>();
      if (poll.mode === 'oneOf' && voterChoices.size > 0)
        return { accepted: false, reason: 'single_choice_already_voted' };
      if (voterChoices.has(vote.optionName)) return { accepted: false, reason: 'duplicate_vote_name' };
      return { accepted: true, reason: null };
    },

    async isActorAllowedByAudience(
      this: PollsManagerServiceThis,
      ctx: PollsManagerContext,
      poll: PollState,
      actorUri: string
    ) {
      if (poll.audience.includes(actorUri)) return true;

      const validatedActorUri = validateHttpIriRef(actorUri);
      if (!validatedActorUri) {
        this.logger.warn('[polls-manager] audience collection membership check skipped invalid actor URI', {
          pollId: poll.pollId,
          actorUri
        });
        return false;
      }

      const collectionsByDataset = new Map<string | undefined, string[]>();
      for (const audienceEntry of poll.audience) {
        if (!this.looksLikeCollectionUri(audienceEntry)) continue;
        const collectionUri = validateHttpIriRef(audienceEntry);
        if (!collectionUri) {
          this.logger.warn('[polls-manager] audience collection membership check skipped invalid collection URI', {
            pollId: poll.pollId,
            collectionUri: audienceEntry,
            actorUri
          });
          continue;
        }
        const dataset = getDatasetFromUri(collectionUri);
        const existing = collectionsByDataset.get(dataset) || [];
        if (!existing.includes(collectionUri)) existing.push(collectionUri);
        collectionsByDataset.set(dataset, existing);
      }

      for (const [dataset, collectionUris] of collectionsByDataset.entries()) {
        for (const batch of chunkAudienceCollections(collectionUris)) {
          if (await this.queryAudienceMembershipBatch(ctx, poll, validatedActorUri, dataset, batch)) return true;
        }
      }
      return false;
    },

    async queryAudienceMembershipBatch(
      this: PollsManagerServiceThis,
      ctx: PollsManagerContext,
      poll: PollState,
      actorUri: string,
      dataset: string | undefined,
      collectionUris: string[]
    ): Promise<boolean> {
      if (!Array.isArray(collectionUris) || collectionUris.length === 0) return false;
      const values = collectionUris.map(collectionUri => `<${collectionUri}>`).join(' ');

      try {
        const isMember = await ctx.call('triplestore.query', {
          query: `
            PREFIX as: <https://www.w3.org/ns/activitystreams#>
            ASK WHERE {
              VALUES ?collectionUri { ${values} }
              ?collectionUri a as:Collection ;
                as:items <${actorUri}> .
            }
          `,
          accept: MIME_TYPES.JSON,
          dataset,
          webId: 'system'
        });
        return Boolean(isMember);
      } catch (error) {
        if (collectionUris.length > 1) {
          const midpoint = Math.ceil(collectionUris.length / 2);
          if (await this.queryAudienceMembershipBatch(ctx, poll, actorUri, dataset, collectionUris.slice(0, midpoint)))
            return true;
          return this.queryAudienceMembershipBatch(ctx, poll, actorUri, dataset, collectionUris.slice(midpoint));
        }

        this.logger.warn('[polls-manager] audience collection membership check failed', {
          pollId: poll.pollId,
          collectionUri: collectionUris[0],
          actorUri,
          error: (error as Error).message
        });
        return false;
      }
    },

    looksLikeCollectionUri(value: unknown) {
      return (
        typeof value === 'string' &&
        (value.includes('/followers') ||
          value.includes('/following') ||
          value.includes('/contacts') ||
          value.includes('/contactRequests') ||
          value.includes('/collections/'))
      );
    },

    extractAudience(question: ApObject, activity: ApObject) {
      const audience = new Set<string>();
      for (const field of ['to', 'cc', 'bto', 'bcc', 'audience']) {
        for (const value of asArray(question[field] ?? activity[field])) {
          if (typeof value === 'string' && value.trim()) audience.add(value.trim());
        }
      }
      return [...audience];
    },

    buildPollUpdateActivity(poll: PollState) {
      const questionObject = {
        id: poll.pollId,
        type: 'Question',
        attributedTo: poll.author,
        updated: poll.updatedAt,
        ...(poll.endTime ? { endTime: poll.endTime, closed: poll.endTime } : {}),
        ...(poll.to.length > 0 ? { to: poll.to } : {}),
        ...(poll.cc.length > 0 ? { cc: poll.cc } : {}),
        [poll.mode]: poll.options.map(option => ({
          type: 'Note',
          name: option.name,
          replies: { type: 'Collection', totalItems: option.totalItems }
        }))
      };

      return {
        type: 'Update',
        actor: poll.author,
        to: [...new Set([...poll.to, ...poll.voters])],
        cc: [...new Set([...poll.cc, ...poll.voters])],
        object: questionObject
      };
    },

    async publishPollUpdate(
      this: PollsManagerServiceThis,
      ctx: PollsManagerContext,
      poll: PollState,
      activity: ApObject
    ) {
      const authorActor = await ctx.call<ApObject | null>('activitypub.actor.get', { actorUri: poll.author });
      const outbox = authorActor?.outbox;
      if (!outbox) {
        this.logger.warn('[polls-manager] Could not resolve author outbox for poll update', {
          pollId: poll.pollId,
          author: poll.author
        });
        return;
      }

      await ctx.call('activitypub.outbox.post', {
        collectionUri: outbox,
        ...activity
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default PollsManagerService;
