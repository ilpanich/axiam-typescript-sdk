import { describe, expect, it } from 'vitest';
import { byCodeUnit } from '../../src/core/compare.js';

describe('byCodeUnit', () => {
  it('orders by UTF-16 code units: upper case first, no locale, surrogates before U+FFFD', () => {
    const ordered = ['', '10', '9', 'Z', 'a', 'a', 'a-', 'aB', 'ab', 'z', 'Ä', 'ä', 'é', 'ñ', '\u{1F600}', '\uFFFD'];
    const shuffled = ordered.map((value, i) => ordered[(i * 7) % ordered.length]!);
    expect([...shuffled].sort(byCodeUnit)).toEqual(ordered);
    expect([...ordered].reverse().sort(byCodeUnit)).toEqual(ordered);
    expect([...shuffled].sort()).toEqual(ordered);
  });
});
