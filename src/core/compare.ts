/**
 * Compares by UTF-16 code units, the order `sort()` has without a function. Not `localeCompare`,
 * which depends on the machine: a plan must read the same everywhere.
 *
 * @internal
 */
export function byCodeUnit(a: string, b: string): number {
  if (a < b) return -1;
  return a > b ? 1 : 0;
}
