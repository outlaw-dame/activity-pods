import { describe, it, expect } from '@jest/globals';
import { getPublicProfilePath } from './publicProfilePath';

describe('getPublicProfilePath', () => {
  it('builds the @user@host path from the actor URI and username', () => {
    expect(getPublicProfilePath('https://pods.example.org/alice', 'alice')).toBe(
      '/network/@alice@pods.example.org?public=true'
    );
  });

  it('keeps a non-default port in the host', () => {
    expect(getPublicProfilePath('http://localhost:3000/bob', 'bob')).toBe('/network/@bob@localhost:3000?public=true');
  });

  it('returns nothing until both values are known, so the link never points at undefined', () => {
    expect(getPublicProfilePath(undefined, 'alice')).toBeUndefined();
    expect(getPublicProfilePath('https://pods.example.org/alice', undefined)).toBeUndefined();
    expect(getPublicProfilePath('not a url', 'alice')).toBeUndefined();
  });
});
