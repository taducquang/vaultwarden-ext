import { describe, expect, it } from 'vitest';
import { WORDLIST, generatePassphrase, generatePassword, normalizeGenOptions, randomInt } from '../src/shared/passwordGen';
import { DEFAULT_GEN_OPTIONS } from '../src/shared/types';

describe('generatePassword', () => {
  it('honours length and clamps to 8..128', () => {
    expect(generatePassword({ length: 33 })).toHaveLength(33);
    expect(generatePassword({ length: 2 })).toHaveLength(8);
    expect(generatePassword({ length: 5000 })).toHaveLength(128);
  });

  it('always contains each enabled class', () => {
    for (let i = 0; i < 300; i++) {
      const p = generatePassword({ length: 8 });
      expect(p).toMatch(/[a-z]/);
      expect(p).toMatch(/[A-Z]/);
      expect(p).toMatch(/[0-9]/);
      expect(p).toMatch(/[^A-Za-z0-9]/);
    }
  });

  it('respects disabled classes', () => {
    for (let i = 0; i < 100; i++) {
      expect(generatePassword({ length: 24, uppercase: false, symbols: false, numbers: false })).toMatch(/^[a-z]+$/);
      expect(generatePassword({ length: 24, lowercase: false, uppercase: false, symbols: false })).toMatch(/^[0-9]+$/);
    }
  });

  it('falls back to lowercase if everything is disabled', () => {
    expect(generatePassword({ uppercase: false, lowercase: false, numbers: false, symbols: false })).toMatch(/^[a-z]+$/);
  });

  it('excludes ambiguous characters when asked', () => {
    for (let i = 0; i < 200; i++) {
      expect(generatePassword({ length: 64, excludeAmbiguous: true })).not.toMatch(/[0O1lI|]/);
    }
  });

  it('is not constant', () => {
    const set = new Set(Array.from({ length: 50 }, () => generatePassword()));
    expect(set.size).toBe(50);
  });
});

describe('generatePassphrase', () => {
  it('has the requested word count, separator and capitalisation', () => {
    const p = generatePassphrase({ words: 5, separator: '.', capitalize: true });
    const parts = p.split('.');
    expect(parts).toHaveLength(5);
    for (const w of parts) expect(w).toMatch(/^[A-Z][a-z]+$/);
  });
  it('can include a number and skip capitalisation', () => {
    const p = generatePassphrase({ words: 4, separator: '-', capitalize: false, includeNumber: true });
    expect(p).toMatch(/^[a-z0-9-]+$/);
    expect(p).toMatch(/\d/);
  });
  it('is selected via mode=passphrase on generatePassword', () => {
    expect(generatePassword({ mode: 'passphrase', words: 3, separator: '_' }).split('_')).toHaveLength(3);
  });
  it('wordlist is clean', () => {
    expect(WORDLIST.length).toBeGreaterThan(256);
    for (const w of WORDLIST) expect(w).toMatch(/^[a-z]{3,6}$/);
  });
});

describe('randomInt', () => {
  it('stays in range and covers it uniformly enough', () => {
    const counts = new Array(7).fill(0);
    for (let i = 0; i < 7000; i++) counts[randomInt(7)]++;
    for (const c of counts) {
      expect(c).toBeGreaterThan(800);
      expect(c).toBeLessThan(1200);
    }
  });
});

describe('normalizeGenOptions', () => {
  it('fills defaults', () => {
    expect(normalizeGenOptions(undefined)).toEqual(DEFAULT_GEN_OPTIONS);
  });
});
