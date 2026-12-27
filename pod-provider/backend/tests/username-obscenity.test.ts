const fs: typeof import('fs') = require('fs');
const path: typeof import('path') = require('path');
const {
  checkUsername,
  containsObscenity
}: typeof import('../utils/username-checker.mts') = require('../utils/username-checker.mts');
const {
  generateSuggestions
}: typeof import('../utils/username-suggestions.mts') = require('../utils/username-suggestions.mts');
const curated: { terms: { id: string }[] } = require('../config/moderation/curated-terms.json');
const backendPackage: { dependencies: Record<string, string> } = require('../package.json');

const fixture = (name: string): string[] =>
  fs
    .readFileSync(path.join(__dirname, 'fixtures', 'username-moderation', name), 'utf8')
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean);

describe('username profanity and slur filter', () => {
  test.each(fixture('must-block.txt'))('blocks %s', name => {
    const result = checkUsername(name);
    expect(result.decision).toBe('block');
  });

  test.each(fixture('must-allow.txt'))('allows %s', name => {
    const result = checkUsername(name);
    expect(result).toMatchObject({ decision: 'allow' });
  });

  test('every curated term blocks itself, so a pattern can never be silently dead', () => {
    const dead = curated.terms.filter(term => !containsObscenity(term.id));
    expect(dead.map(term => term.id)).toEqual([]);
  });

  test('profanity and slurs always block and are never sent for review', () => {
    for (const name of ['wetback', 'tranny', 'n1gg4', 'fuuuck']) {
      const result = checkUsername(name);
      expect(result.decision).toBe('block');
      expect(result.reasons).toEqual(['profanity']);
    }
  });

  test('a refused name tells the user nothing about which term matched', () => {
    const result = checkUsername('raghead_99');
    expect(result.message).toBe('Username not allowed');
    expect(JSON.stringify(result.reasons)).not.toContain('raghead');
  });

  test('suggestions never echo a name refused for its content, but keep the base of an ordinary name', () => {
    for (let i = 0; i < 5; i++) {
      const suggestions = generateSuggestions('wetback');
      expect(suggestions.length).toBeGreaterThan(0);
      for (const suggestion of suggestions) {
        expect(suggestion).not.toContain('wetback');
        expect(checkUsername(suggestion).decision).toBe('allow');
      }
    }
    expect(generateSuggestions('alice').some(s => s.startsWith('alice'))).toBe(true);
  });

  test('obscenity is pinned to an exact version and the old library is gone', () => {
    expect(backendPackage.dependencies.obscenity).toBe('0.4.6');
    expect(backendPackage.dependencies['@2toad/profanity']).toBeUndefined();
  });
});
