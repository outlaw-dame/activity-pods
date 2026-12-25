'use strict';

/**
 * Answers a `buildFollowLookupQuery(..., { pendingOnly: true })` query from a
 * list of outbox Follow records, applying only the conditions the query text
 * actually contains, so a test fails if the builder drops one of them.
 *
 * A record: { id, outbox, object, published (ISO, default now), answered
 * ('Accept' | 'Reject'), undone (boolean) }.
 */
const answerPendingFollowQuery = (query, follows, now = Date.now()) => {
  const cutoff = /"([^"]+)"\^\^xsd:dateTime/u.exec(query)?.[1];
  const checksAnswers = /VALUES \?answerType \{ as:Accept as:Reject \}/u.test(query);
  const checksUndo = /\?undo a as:Undo/u.test(query);
  return follows
    .filter(
      follow =>
        query.includes(`<${follow.outbox}> as:items ?follow`) &&
        query.includes(`as:object <${follow.object}>`) &&
        (!cutoff || Date.parse(follow.published || new Date(now).toISOString()) >= Date.parse(cutoff)) &&
        !(checksAnswers && follow.answered) &&
        !(checksUndo && follow.undone)
    )
    .map(follow => ({ follow: { value: follow.id } }));
};

module.exports = { answerPendingFollowQuery };
