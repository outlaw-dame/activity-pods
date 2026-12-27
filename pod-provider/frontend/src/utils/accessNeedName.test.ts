import { expect, test } from '@jest/globals';
import { accessNeedName } from './accessNeedName';

test('names an access need by its rights and the kind of data', () => {
  const messages = { label: { en: 'Messages', fr: 'Messages (fr)' }, types: ['as:Note'] };
  expect(accessNeedName(['Read', 'Write'], messages, 'en')).toBe('Read/Write Messages');
  expect(accessNeedName(['Lire'], messages, 'fr')).toBe('Lire Messages (fr)');
});

test('falls back to the types when the kind of data has no label in the language', () => {
  expect(accessNeedName(['Read'], { label: { fr: 'Vidéos' }, types: ['as:Video', 'as:Audio'] }, 'en')).toBe(
    'Read as:Video, as:Audio'
  );
  expect(accessNeedName(['Read'], { types: ['as:Video'] }, 'en')).toBe('Read as:Video');
  expect(accessNeedName(['Read'], {}, 'en')).toBe('Read');
});
