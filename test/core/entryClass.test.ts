// `instanceof` across two copies of the SDK (src/core/entryClass.ts). Every entry of the published
// package is bundled by itself; loading the modules twice gives the same two copies here.
// scripts/check-package.mjs repeats the cases on the built package.

import { inspect } from 'node:util';
import { beforeAll, describe, expect, it, vi } from 'vitest';

type Copy = Awaited<ReturnType<typeof load>>;

async function load() {
  vi.resetModules();
  const errors = await import('../../src/core/errors.js');
  const management = await import('../../src/management/errors.js');
  const { OpaqueUnavailableError } = await import('../../src/core/opaque.js');
  const { SetRefusedError } = await import('../../src/node/ssf.js');
  const { ResourceResolutionError } = await import('../../src/middleware/authzCore.js');
  const { WebhookVerifyError } = await import('../../src/node/webhook.js');
  const { AuthzRequesterClosedError } = await import('../../src/amqp/authzRequester.js');
  const { Sensitive } = await import('../../src/core/sensitive.js');
  return {
    ...errors, ...management, OpaqueUnavailableError, SetRefusedError, ResourceResolutionError, WebhookVerifyError,
    AuthzRequesterClosedError, Sensitive,
  };
}

/** Each class with an instance of it and the SDK classes it extends. */
function instances(sdk: Copy): Record<string, [object, string[]]> {
  return {
    AuthError: [new sdk.AuthError('m'), ['AxiamError']],
    OAuthProtocolError: [new sdk.OAuthProtocolError('e'), ['AuthError', 'AxiamError']],
    SetRefusedError: [new sdk.SetRefusedError('malformed', 'd'), ['AuthError', 'AxiamError']],
    AuthzError: [new sdk.AuthzError('m'), ['AxiamError']],
    NotFoundError: [new sdk.NotFoundError('op', 'm'), ['AuthzError', 'AxiamError']],
    ConflictError: [new sdk.ConflictError('op', 'm'), ['AuthzError', 'AxiamError']],
    NetworkError: [new sdk.NetworkError('m'), ['AxiamError']],
    ValidationError: [new sdk.ValidationError('op', 400, 'm', []), ['NetworkError', 'AxiamError']],
    OpaqueUnavailableError: [new sdk.OpaqueUnavailableError(), ['NetworkError', 'AxiamError']],
    ResourceResolutionError: [new sdk.ResourceResolutionError('m'), []],
    WebhookVerifyError: [new sdk.WebhookVerifyError('malformed_header', 'm'), []],
    AuthzRequesterClosedError: [new sdk.AuthzRequesterClosedError(), []],
    Sensitive: [new sdk.Sensitive('v'), []],
  };
}

const CLASSES = [
  'AxiamError', 'AuthError', 'OAuthProtocolError', 'SetRefusedError', 'AuthzError', 'NotFoundError', 'ConflictError',
  'NetworkError', 'ValidationError', 'OpaqueUnavailableError', 'ResourceResolutionError', 'WebhookVerifyError',
  'AuthzRequesterClosedError', 'Sensitive',
] as const;

describe('instanceof across copies of the SDK', () => {
  let one: Copy;
  let two: Copy;
  const matches = (value: unknown, sdk: Copy): string[] => CLASSES.filter((name) => value instanceof sdk[name]).sort();

  beforeAll(async () => {
    one = await load();
    two = await load();
    expect(one.AuthError).not.toBe(two.AuthError);
  });

  it('matches its own class and its bases, and no other class, in both copies', () => {
    for (const [name, [instance, bases]] of Object.entries(instances(one))) {
      const expected = [name, ...bases].sort();
      expect(matches(instance, one), name).toEqual(expected);
      expect(matches(instance, two), name).toEqual(expected);
      expect(instance instanceof Error, name).toBe(name !== 'Sensitive');
    }
  });

  it("treats an application's own subclass as an ordinary class", () => {
    class MyError extends one.AuthError {}
    class Token extends one.Sensitive<string> {}
    class MyBase extends one.AxiamError {
      constructor() {
        super('mine');
      }
    }
    const mine = Object.setPrototypeOf(new MyError('m'), MyError.prototype) as MyError;
    expect(mine instanceof MyError).toBe(true);
    expect(matches(mine, one)).toEqual(['AuthError', 'AxiamError']);
    expect(matches(mine, two)).toEqual(['AuthError', 'AxiamError']);
    expect(new one.AuthError('m') instanceof MyError).toBe(false);
    expect(new two.AuthError('m') instanceof MyError).toBe(false);
    expect(new MyBase() instanceof MyBase).toBe(true);
    expect(matches(new MyBase(), two)).toEqual(['AxiamError']);
    expect(new one.AuthError('m') instanceof MyBase).toBe(false);
    expect(new Token('v') instanceof Token).toBe(true);
    expect(new Token('v') instanceof two.Sensitive).toBe(true);
    expect(new two.Sensitive('v') instanceof Token).toBe(false);
  });

  it('matches no primitive, foreign object, foreign error or prototype', () => {
    const lookalike = Object.assign(new Error('m'), { name: 'AuthError' });
    const values = [
      undefined, null, 0, '', 'AuthError', true, 1n, Symbol('s'), {}, [], () => {}, Object.create(null), new Error('m'), lookalike,
      { name: 'AuthError', message: 'm' }, { expose: () => 'v' }, JSON.parse(JSON.stringify(new one.AuthError('m'))),
      { ...new one.AuthError('m') }, one.AuthError,
    ];
    for (const value of values) expect(matches(value, two)).toEqual([]);
    expect(one.AuthError.prototype instanceof two.AuthError).toBe(false);
    expect(one.AuthError.prototype instanceof one.AuthError).toBe(false);
  });

  it('adds nothing that enumerates, prints or gives the value of a Sensitive', () => {
    const value = `v-${Math.random()}`;
    const secret = new one.Sensitive(value);
    const reachable: unknown[] = [];
    for (let at: object | null = secret; at !== null && at !== Object.prototype; at = Object.getPrototypeOf(at)) {
      for (const key of Reflect.ownKeys(at)) {
        const member = (at as Record<PropertyKey, unknown>)[key];
        if (typeof member !== 'function') reachable.push(member);
      }
    }
    expect(reachable.every((member) => member === true)).toBe(true);
    expect(Reflect.ownKeys(secret)).toEqual([]);
    for (const text of [inspect(secret, { showHidden: true }), String(secret), JSON.stringify(secret)]) {
      expect(text.includes(value)).toBe(false);
    }
    expect(Object.keys(new one.AuthError('m')).sort()).toEqual(['name', 'reason', 'reasonCode']);
    for (const key in new one.AuthError('m')) expect(['name', 'reason', 'reasonCode']).toContain(key);
  });

  it('exports the error classes from the node entry', async () => {
    const node = await import('../../src/node/index.js');
    const main = await import('../../src/index.js');
    const names = [
      'AxiamError', 'AuthError', 'AuthzError', 'NetworkError', 'OAuthProtocolError', 'NotFoundError', 'ConflictError',
      'ValidationError', 'OpaqueUnavailableError',
    ] as const;
    for (const name of names) expect((node as Record<string, unknown>)[name], name).toBe(main[name]);
  });
});
