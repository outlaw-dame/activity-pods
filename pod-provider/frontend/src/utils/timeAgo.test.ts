import { expect, test } from '@jest/globals';
import { timeAgo } from './timeAgo';

const NOW = Date.parse('2026-12-26T12:00:00.000Z');
const ago = (seconds: number) => timeAgo(new Date(NOW - seconds * 1000).toISOString(), 'en', NOW);

test('uses the largest unit that fits', () => {
  expect(ago(20)).toBe('now');
  expect(ago(3 * 60)).toBe('3 min. ago');
  expect(ago(2 * 3600 + 59 * 60)).toBe('2 hr. ago');
  expect(ago(2 * 86400)).toBe('2 days ago');
  expect(ago(15 * 86400)).toBe('2 wk. ago');
});

test('a clock running ahead reads as now, and a missing date as nothing', () => {
  expect(ago(-90)).toBe('now');
  expect(timeAgo(null, 'en', NOW)).toBeNull();
  expect(timeAgo('soon', 'en', NOW)).toBeNull();
});
