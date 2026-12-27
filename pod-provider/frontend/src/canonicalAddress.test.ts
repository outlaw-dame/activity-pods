import { describe, test, expect } from '@jest/globals';
import canonicalAddress from './canonicalAddress';

const at = (href: string) => new URL(href);

describe('canonicalAddress', () => {
  test('moves the app to its configured address, keeping the page', () => {
    expect(canonicalAddress('https://pods.example/', at('https://old-ui.example/settings/profiles?x=1#top'))).toBe(
      'https://pods.example/settings/profiles?x=1#top'
    );
  });

  test('stays when the app is already there', () => {
    expect(canonicalAddress('https://pods.example/', at('https://pods.example/network'))).toBeNull();
  });

  test('ignores a missing or unsafe address', () => {
    expect(canonicalAddress(null, at('https://old-ui.example/'))).toBeNull();
    expect(canonicalAddress('', at('https://old-ui.example/'))).toBeNull();
    expect(canonicalAddress('not a url', at('https://old-ui.example/'))).toBeNull();
    expect(canonicalAddress('javascript:alert(1)', at('https://old-ui.example/'))).toBeNull();
    expect(canonicalAddress('https://u:p@pods.example/', at('https://old-ui.example/'))).toBeNull();
  });
});
