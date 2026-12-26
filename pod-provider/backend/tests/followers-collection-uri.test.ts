'use strict';

const { isPossibleFollowersCollectionUri } = require('../utils/followers-collection-uri.mts');

describe('isPossibleFollowersCollectionUri', () => {
  test.each([
    ['https://pod.example/alice/followers', true],
    ['https://pod.example/alice/followers/', true],
    ['https://pod.example/alice/inbox', false],
    ['https://pod.example/alice/outbox', false],
    ['https://pod.example/alice/liked', false],
    ['https://pod.example/alice/followers-archive', false],
    ['https://pod.example/followers/alice/inbox', false],
    ['not a uri', false],
    [undefined, false]
  ])('%s -> %s', (uri, expected) => {
    expect(isPossibleFollowersCollectionUri(uri)).toBe(expected);
  });
});
