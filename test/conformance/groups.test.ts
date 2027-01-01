// Every group of `conformance-vectors.json` is either run by a file of this directory or named
// here as not binding this SDK. A group the file gains fails this test.

import { readdirSync, readFileSync } from 'node:fs';
import { expect, it } from 'vitest';

import { groups } from './vectors.js';

/** §10.3 rule 5 binds an SDK that has a possession helper on its validation result; this one has none. */
const NOT_BINDING = ['possession'];

it('covers every group of the vectors file', () => {
  const run = readdirSync(new URL('.', import.meta.url))
    .filter((f) => f.endsWith('.test.ts') && f !== 'groups.test.ts')
    .flatMap((f) => [...readFileSync(new URL(f, import.meta.url), 'utf8').matchAll(/group\('([a-z_]+)'\)/g)])
    .map((m) => m[1]!);
  expect(Object.keys(groups).sort()).toEqual([...run, ...NOT_BINDING].sort());
});
