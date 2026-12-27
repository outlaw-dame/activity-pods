import { describe, expect, it } from '@jest/globals';
import en from './en';
import es from './es';
import fr from './fr';
import ja from './ja';
import pt from './pt';

interface Messages {
  [key: string]: string | Messages;
}

const flatten = (messages: Messages, prefix = ''): Record<string, string> =>
  Object.entries(messages).reduce<Record<string, string>>(
    (all, [key, value]) =>
      typeof value === 'string' ? { ...all, [prefix + key]: value } : { ...all, ...flatten(value, `${prefix + key}.`) },
    {}
  );

const placeholders = (text: string) => Array.from(new Set(text.match(/%\{\w+\}/g) || [])).sort();

const english = flatten(en as unknown as Messages);

describe.each([
  ['es', flatten(es as unknown as Messages)],
  ['fr', flatten(fr as unknown as Messages)],
  ['ja', flatten(ja as unknown as Messages)],
  ['pt', flatten(pt as unknown as Messages)]
])('%s messages', (_locale, messages) => {
  it('have a text for every English one', () => {
    expect(Object.keys(english).filter(key => !messages[key])).toEqual([]);
  });

  it('keep the placeholders and the plural forms', () => {
    const differs = Object.keys(english).filter(
      key =>
        messages[key] &&
        (placeholders(messages[key]).join() !== placeholders(english[key]).join() ||
          messages[key].split('||||').length !== english[key].split('||||').length)
    );
    expect(differs).toEqual([]);
  });
});
