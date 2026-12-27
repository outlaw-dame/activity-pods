'use strict';

const { PollVotesNotRepliesMiddleware, isBareVote } = require('../middlewares/poll-votes-not-replies.mts');

const BASE = 'https://pods.example/';
const POLL = 'https://pods.example/alice/as/note/poll-1';
const ACTION = 'activitypub.reply.processActivity';

const vote = (extra = {}) => ({
  type: 'Create',
  actor: 'https://mastodon.example/users/bob',
  object: { id: 'https://mastodon.example/votes/1', type: 'Note', name: 'Yes', inReplyTo: POLL, ...extra }
});

function wrap(options = {}) {
  const middleware = PollVotesNotRepliesMiddleware({ baseUrl: BASE, ...options });
  const next = jest.fn(async () => 'added-as-reply');
  return { next, handler: middleware.localAction(next, { name: ACTION }) };
}

function context(activity: ReturnType<typeof vote>, { isPoll = true, key = 'postReply', fail = false } = {}) {
  return {
    params: { key, boxType: 'inbox', dereferencedActivity: activity },
    call: jest.fn(async (action, params) => {
      if (action !== 'triplestore.query') throw new Error(`unexpected call ${action}`);
      if (fail) throw new Error('store down');
      expect(params).toMatchObject({ dataset: 'alice', webId: 'system' });
      expect(params.query).toContain(`<${POLL}>`);
      return isPoll;
    })
  };
}

describe('PollVotesNotRepliesMiddleware', () => {
  test('tells a bare vote from a reply with text', () => {
    expect(isBareVote(vote().object)).toBe(true);
    expect(isBareVote(vote({ content: '<p>Yes, and here is why</p>' }).object)).toBe(false);
    expect(isBareVote(vote({ contentMap: { en: 'why' } }).object)).toBe(false);
    expect(isBareVote({ type: 'Note', content: 'hi', inReplyTo: POLL })).toBe(false);
  });

  test('a vote on a poll held here is not added to its replies', async () => {
    const { next, handler } = wrap();
    const activity = vote();
    await expect(handler(context(activity))).resolves.toBe(activity);
    expect(next).not.toHaveBeenCalled();
  });

  test('a named Note answering a post that is not a poll stays a reply', async () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- next is part of what wrap() returns
    const { next, handler } = wrap();
    await expect(handler(context(vote(), { isPoll: false }))).resolves.toBe('added-as-reply');
  });

  test('a vote with text of its own stays a reply, with no read', async () => {
    const { next, handler } = wrap();
    const ctx = context(vote({ content: 'Yes, because…' }));
    await handler(ctx);
    expect(next).toHaveBeenCalledTimes(1);
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('a vote on a poll elsewhere, other reply handlers and a failed read keep SemApps handling', async () => {
    const remote = wrap();
    const ctx = context(vote({ inReplyTo: 'https://mastodon.example/polls/9' }));
    await remote.handler(ctx);
    expect(remote.next).toHaveBeenCalledTimes(1);
    expect(ctx.call).not.toHaveBeenCalled();

    const other = wrap();
    await other.handler(context(vote(), { key: 'deleteNote' }));
    expect(other.next).toHaveBeenCalledTimes(1);

    const failing = wrap();
    await failing.handler(context(vote(), { fail: true }));
    expect(failing.next).toHaveBeenCalledTimes(1);
  });

  test('off switch and other actions', () => {
    const next = jest.fn();
    expect(PollVotesNotRepliesMiddleware({ baseUrl: BASE, enabled: false }).localAction(next, { name: ACTION })).toBe(
      next
    );
    expect(
      PollVotesNotRepliesMiddleware({ baseUrl: BASE }).localAction(next, { name: 'activitypub.reply.addReply' })
    ).toBe(next);
  });
});
