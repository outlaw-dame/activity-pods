import { useSyncExternalStore } from 'react';
import { applyColors } from './tokens';
import type { Mode } from './tokens';

/** What the person chose: a mode, or "auto" to follow their device. */
export type ColorChoice = Mode | 'auto';

// Not in the store of react-admin, which signing out empties.
const KEY = 'color_mode';
const listeners = new Set<() => void>();
const device = typeof window.matchMedia === 'function' ? window.matchMedia('(prefers-color-scheme: dark)') : null;

const readChoice = (): ColorChoice => {
  try {
    const stored = localStorage.getItem(KEY);
    return stored === 'light' || stored === 'dark' ? stored : 'auto';
  } catch {
    // Storage may be blocked.
    return 'auto';
  }
};

let choice = readChoice();

export const getColorChoice = () => choice;
export const getMode = (): Mode => (choice === 'auto' ? (device?.matches ? 'dark' : 'light') : choice);

const update = () => {
  applyColors(getMode(), document.documentElement);
  listeners.forEach(listener => listener());
};

export const setColorChoice = (next: ColorChoice) => {
  choice = next;
  try {
    if (next === 'auto') localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, next);
  } catch {
    // It then lasts until the page is closed.
  }
  update();
};

device?.addEventListener?.('change', update);
// Another tab changed it.
window.addEventListener('storage', event => {
  if (event.key !== KEY && event.key !== null) return;
  choice = readChoice();
  update();
});
update();

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
};

export const useMode = () => useSyncExternalStore(subscribe, getMode);
export const useColorChoice = () => useSyncExternalStore(subscribe, getColorChoice);
