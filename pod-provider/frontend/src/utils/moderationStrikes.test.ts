import { describe, expect, it } from '@jest/globals';
import { parsePostAddress, parseSpaceAddress, postOfReport, strikeState } from './moderationStrikes';
import type { ModerationStrike } from './moderationStrikes';

describe('parsePostAddress', () => {
  it('takes the ids of both networks', () => {
    const atUri = 'at://did:plc:abc/app.bsky.feed.post/3k';
    const inSpace = 'at:space/did:plc:abc/com.example.space/self/did:plc:def/app.bsky.feed.post/3k';
    expect(parsePostAddress(` ${atUri} `)).toEqual({ target: { atUri } });
    expect(parsePostAddress(inSpace)).toEqual({ target: { atUri: inSpace } });
    const apObjectId = 'https://remote.example/users/alice/statuses/1';
    expect(parsePostAddress(apObjectId)).toEqual({ target: { apObjectId } });
  });

  it('turns a Bluesky link into the id of its post', () => {
    expect(parsePostAddress('https://bsky.app/profile/did:plc:abc/post/3k')).toEqual({
      target: { atUri: 'at://did:plc:abc/app.bsky.feed.post/3k' }
    });
    expect(parsePostAddress('https://bsky.app/profile/alice.example/post/3k')).toEqual({
      handle: 'alice.example',
      collection: 'app.bsky.feed.post',
      rkey: '3k'
    });
  });

  it('refuses the address of a page, which would take nothing down', () => {
    expect(parsePostAddress('https://remote.example/@alice/1')).toEqual({ error: 'web_page' });
    expect(parsePostAddress('https://bsky.app/profile/alice.example')).toEqual({ error: 'web_page' });
  });

  it('refuses what is no address', () => {
    expect(parsePostAddress('alice')).toEqual({ error: 'invalid' });
    expect(parsePostAddress('javascript:alert(1)')).toEqual({ error: 'invalid' });
  });
});

describe('parseSpaceAddress', () => {
  it('takes a space, not a post in it', () => {
    expect(parseSpaceAddress('at:space/did:plc:abc/com.example.space/self')).toBe(
      'at:space/did:plc:abc/com.example.space/self'
    );
    expect(
      parseSpaceAddress('at:space/did:plc:abc/com.example.space/self/did:plc:def/app.bsky.feed.post/3k')
    ).toBeNull();
    expect(parseSpaceAddress('https://remote.example/space')).toBeNull();
  });
});

describe('postOfReport', () => {
  const apObjectId = 'https://remote.example/notes/1';
  const atUri = 'at://did:plc:abc/app.bsky.feed.post/3k';

  it('names a post on both networks by the one it comes from', () => {
    const object = { canonicalObjectId: 'x', activityPubObjectId: apObjectId, atUri };
    expect(postOfReport({ subject: { kind: 'object', authoritativeProtocol: 'at', object } })).toEqual({ atUri });
    expect(postOfReport({ subject: { kind: 'object', authoritativeProtocol: 'ap', object } })).toEqual({ apObjectId });
  });

  it('falls back to the canonical id', () => {
    expect(postOfReport({ subject: { kind: 'object', object: { canonicalObjectId: atUri } } })).toEqual({ atUri });
    expect(postOfReport({ subject: { kind: 'object', object: { canonicalObjectId: 'urn:x' } } })).toBeNull();
  });

  it('is null for a report about an account', () => {
    expect(postOfReport({ subject: { kind: 'account' } })).toBeNull();
  });
});

describe('strikeState', () => {
  const strike = (changes: Partial<ModerationStrike>): ModerationStrike => ({
    id: '1',
    kind: 'post',
    target: {},
    reasonType: 'spam',
    createdAt: '2026-12-27T00:00:00Z',
    status: 'active',
    ...changes
  });

  it('follows the appeal', () => {
    const at = '2026-12-27T01:00:00Z';
    expect(strikeState(strike({}))).toBe('active');
    expect(strikeState(strike({ appeal: { at } }))).toBe('appealed');
    expect(strikeState(strike({ appeal: { at, decision: 'rejected' } }))).toBe('kept');
    expect(strikeState(strike({ status: 'lifted', appeal: { at, decision: 'upheld' } }))).toBe('lifted');
  });
});
