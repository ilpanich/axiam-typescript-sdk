/**
 * `text` with its control characters (and the Unicode line separators) written as
 * `\uXXXX`, for a log: text from outside must not start a line of its own
 * (CONTRACT.md §12.8 rule 6).
 *
 * @internal
 */
export function logText(text: string): string {
  return text.replace(
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
}
