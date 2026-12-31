/**
 * Keep personal data out of `console.log` / `util.inspect` of an answer
 * (CONTRACT.md §27.18 (c)).
 *
 * The members stay ordinary, readable and serializable: only the debug
 * rendering shows a placeholder. A copy made with a spread does not carry it.
 */

const NODE_INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');

/**
 * A copy of `value` whose debug rendering replaces each of `members`.
 *
 * @internal
 */
export function hideFromInspect<T extends object>(value: T, members: readonly (keyof T)[]): T {
  const copy = { ...value };
  Object.defineProperty(copy, NODE_INSPECT_CUSTOM, {
    enumerable: false,
    value(this: T) {
      const shown: Record<PropertyKey, unknown> = { ...(this as object) };
      for (const member of members) {
        if (shown[member] !== undefined) shown[member] = '[PERSONAL DATA]';
      }
      return shown;
    },
  });
  return copy;
}
