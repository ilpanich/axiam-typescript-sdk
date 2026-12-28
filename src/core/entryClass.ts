/**
 * Makes `instanceof type` hold for an instance of any copy of `type`.
 *
 * Every entry of the package is bundled by itself (`splitting: false`, which keeps the Node
 * transports out of the browser bundle), so `axiam-sdk`, `axiam-sdk/node` and the others each carry
 * their own `AuthError`, and the CommonJS and ES module builds do so again. Without this, an error
 * of a `/node` client is not an `AuthError` to the guards of `/middleware`, nor to an application
 * that imports the class from `axiam-sdk`.
 *
 * The mark is a `Symbol.for` key on the prototype, so it is inherited as the class is: an instance
 * has the marks of its class and of its bases. It says which class, and nothing else.
 *
 * Call it right after the class (a `static` block would need a newer browser than the rest of the
 * bundle). A class that extends `type` without a call, such as an application's own, keeps the
 * ordinary `instanceof`.
 *
 * @internal
 */
export function entryClass(type: { readonly prototype: object }, name: string): void {
  const mark = Symbol.for(`axiam-sdk.${name}`);
  Object.defineProperty(type.prototype, mark, { value: true });
  Object.defineProperty(type, Symbol.hasInstance, {
    value(this: unknown, value: unknown): boolean {
      if (Function.prototype[Symbol.hasInstance].call(this as () => void, value)) return true;
      if (this !== type || typeof value !== 'object' || value === null) return false;
      // Of the prototype, not of the value: a class's own prototype is no instance of it.
      const prototype = Object.getPrototypeOf(value) as Record<symbol, unknown> | null;
      return prototype?.[mark] === true;
    },
  });
}
