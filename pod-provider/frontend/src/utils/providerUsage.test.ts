import { describe, expect, it } from '@jest/globals';
import { chartPaths, formatBytes, formatShare, sumOfDays } from './providerUsage';

describe('formatBytes', () => {
  it('picks the unit and keeps three digits at most', () => {
    expect(formatBytes(0, 'en')).toBe('0 byte');
    expect(formatBytes(1_120_000_000_000, 'en')).toBe('1.12 TB');
    expect(formatBytes(18_340_000_000, 'en')).toBe('18.3 GB');
    expect(formatBytes(983_400_000, 'en')).toBe('983 MB');
  });

  it('never reads as a thousand of a unit', () => {
    expect(formatBytes(999_700, 'en')).toBe('1 MB');
  });
});

describe('formatShare', () => {
  it('does not call a little nothing', () => {
    expect(formatShare(1, 1000, 'en')).toBe('<1%');
    expect(formatShare(0, 1000, 'en')).toBe('0%');
    expect(formatShare(670, 1000, 'en')).toBe('67%');
    expect(formatShare(5, 0, 'en')).toBe('0%');
  });
});

describe('sumOfDays', () => {
  it('adds up the measured days, and says when they begin', () => {
    const day = { at: '2026-12-27T00:00:00.000Z', sent: 5, received: 2 };
    expect(sumOfDays([null, day, { ...day, at: '2026-12-28T00:00:00.000Z' }])).toEqual({ bytes: 14, since: day.at });
    expect(sumOfDays([null, null])).toEqual({ bytes: 0, since: null });
  });
});

describe('chartPaths', () => {
  it('draws from 0 at the bottom to the maximum at the top', () => {
    expect(chartPaths([0, 5, 10], 10, 100, 40)).toEqual({
      line: 'M0 40L50 20L100 0',
      area: 'M0 40L50 20L100 0L100 40L0 40Z'
    });
  });

  it('leaves a gap where nothing was measured', () => {
    expect(chartPaths([10, 10, null, 0, 0], 10, 100, 40).line).toBe('M0 0L25 0M75 40L100 40');
  });

  it('shows a lone measurement, also at the edge', () => {
    expect(chartPaths([null, null, 5], 10, 100, 40).line).toBe('M50 20L100 20');
  });

  it('is empty with nothing measured, and flat when nothing was used', () => {
    expect(chartPaths([null, null], 10, 100, 40)).toEqual({ line: '', area: '' });
    expect(chartPaths([0, 0], 0, 100, 40).line).toBe('M0 40L100 40');
  });
});
