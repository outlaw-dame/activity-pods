import { describe, expect, it } from '@jest/globals';
import { matchLocale } from './matchLocale';

const available = [{ locale: 'en' }, { locale: 'fr' }, { locale: 'es' }, { locale: 'pt' }, { locale: 'ja' }];

describe('matchLocale', () => {
  it('takes the same language, whatever its case', () => {
    expect(matchLocale('fr', available)).toBe('fr');
    expect(matchLocale('ES', available)).toBe('es');
  });

  it('takes the base language of a regional tag', () => {
    expect(matchLocale('es-MX', available)).toBe('es');
    expect(matchLocale('pt-BR', available)).toBe('pt');
    expect(matchLocale('ja-JP', available)).toBe('ja');
    expect(matchLocale('fr_CA', available)).toBe('fr');
  });

  it('gives null for a language that is not offered, or none', () => {
    expect(matchLocale('de', available)).toBeNull();
    expect(matchLocale(undefined, available)).toBeNull();
    expect(matchLocale(['es'], available)).toBeNull();
  });
});
