/**
 * `value` without the slashes at its end. A loop and not `/\/+$/`, which takes quadratic time on
 * many slashes that something else follows.
 *
 * @internal
 */
export function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') end -= 1;
  return value.slice(0, end);
}
