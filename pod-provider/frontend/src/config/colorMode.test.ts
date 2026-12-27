import { describe, test, expect, beforeEach, jest } from '@jest/globals';
import { getContrastRatio } from '@mui/material/styles';
import { palettes } from './tokens';
import type { Mode } from './tokens';

/** A color with transparency, over the page's surface. */
const over = (color: string, surface: string) => {
  const channel = (hex: string, at: number) => parseInt(hex.slice(at, at + 2), 16);
  const alpha = color.length === 9 ? channel(color, 7) / 255 : 1;
  const mixed = [1, 3, 5].map(at => Math.round(channel(color, at) * alpha + channel(surface, at) * (1 - alpha)));
  return `rgb(${mixed.join(', ')})`;
};

const MODES: Mode[] = ['light', 'dark'];
const TEXT = [
  'dark',
  'dark75',
  'muted',
  'text',
  'successText',
  'dangerText',
  'chartPurpleText',
  'chartBlueText'
] as const;

describe('the colors', () => {
  test.each(MODES)('of text read well on every background in %s mode', (mode: Mode) => {
    const palette = palettes[mode];
    const faint = TEXT.flatMap(name =>
      [palette.page, palette.surface, palette.card]
        .map(background => getContrastRatio(over(palette[name], background), over(background, background)))
        .filter(ratio => ratio < 4.5)
        .map(ratio => `${name}: ${ratio}`)
    );
    expect(faint).toEqual([]);
  });
});

describe('the choice', () => {
  const load = () => {
    jest.resetModules();
    return require('./colorMode') as typeof import('./colorMode');
  };
  const page = () => document.documentElement.style.getPropertyValue('--pod-page');
  const deviceIs = (dark: boolean) => {
    const listeners: (() => void)[] = [];
    const query = { matches: dark, addEventListener: (_type: string, run: () => void) => listeners.push(run) };
    window.matchMedia = (() => query) as unknown as typeof window.matchMedia;
    return (next: boolean) => {
      query.matches = next;
      listeners.forEach(run => run());
    };
  };
  beforeEach(() => localStorage.clear());

  test('follows the device until one is made', () => {
    const change = deviceIs(true);
    const { getColorChoice, getMode, setColorChoice } = load();
    expect([getColorChoice(), getMode(), page()]).toEqual(['auto', 'dark', palettes.dark.page]);
    change(false);
    expect([getMode(), page()]).toEqual(['light', palettes.light.page]);
    setColorChoice('dark');
    change(false);
    expect([getMode(), page()]).toEqual(['dark', palettes.dark.page]);
  });

  test('is kept, and forgotten when back to automatic', () => {
    deviceIs(false);
    load().setColorChoice('dark');
    expect(load().getMode()).toBe('dark');
    load().setColorChoice('auto');
    expect(load().getMode()).toBe('light');
  });
});
