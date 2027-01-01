// The shared loader for `testdata/conformance-vectors.json` (CONTRACT.md §34.21). The file is
// vendored unchanged; each group is run by one test file in this directory through the SDK's public
// entry points. The keys in it are for tests only.

import vectors from '../../testdata/conformance-vectors.json' with { type: 'json' };

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Vector = any;

export const groups: Record<string, Vector> = (vectors as Vector).groups;

export function group(name: string): Vector {
  const found = groups[name];
  if (found === undefined) throw new Error(`conformance-vectors.json has no group ${name}`);
  return found;
}

/** `expect` must be one of `known`: an unknown value fails the test instead of passing silently. */
export function expectation<T extends string>(value: unknown, known: readonly T[]): T {
  if (!known.includes(value as T)) throw new Error(`unknown expect value ${JSON.stringify(value)}`);
  return value as T;
}
