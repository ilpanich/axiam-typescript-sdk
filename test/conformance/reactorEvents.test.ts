// `reactor_events` — CONTRACT.md §22.2 / §22.3. The cases run in order with one nonce store, each
// as one delivery to the runtime, which also shows that the runtime survives every one of them.

import type { ConsumeMessage } from 'amqplib';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { InMemoryNonceStore } from '../../src/amqp/consumer.js';
import { allow, dispatchReactorDelivery, type ReactorChannel } from '../../src/amqp/reactor/index.js';
import { expectation, group, type Vector } from './vectors.js';

const { now, tenant_id, subkey_hex, cases } = group('reactor_events');
const nonceStore = new InMemoryNonceStore();

beforeAll(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(now * 1000);
});
afterAll(() => vi.useRealTimers());

const body = (parts: Vector[]): Buffer =>
  Buffer.concat(
    parts.flatMap((p) => Array.from({ length: p.repeat ?? 1 }, () => Buffer.from(p.b64, 'base64'))),
  );

describe('conformance: reactor_events', () => {
  it.each(cases as Vector[])('$name', async (vector) => {
    const settled: string[] = [];
    const warnings: unknown[] = [];
    let published = 0;
    let handled = 0;
    const channel: ReactorChannel = {
      ack: () => void settled.push('ack'),
      nack: (_m, _all, requeue) => void settled.push(requeue ? 'requeue' : 'nack'),
      sendToQueue: () => {
        published += 1;
        return true;
      },
    };
    const msg = {
      content: body(vector.body_parts),
      fields: { exchange: 'axiam.reactor.events', routingKey: 'k' },
      properties: { replyTo: 'reply', correlationId: 'c' },
    } as unknown as ConsumeMessage;

    await dispatchReactorDelivery(
      channel,
      msg,
      {
        signingKey: Buffer.from(subkey_hex, 'hex'),
        tenantId: tenant_id,
        mode: 'intercept',
        skewMs: 300_000,
        nonceStore,
        logger: { warn: (...args) => void warnings.push(args) },
      },
      () => {
        handled += 1;
        return allow();
      },
    );

    const handle = expectation(vector.expect, ['handle', 'refuse']) === 'handle';
    expect({ handled, published, settled }).toEqual(
      handle ? { handled: 1, published: 1, settled: ['ack'] } : { handled: 0, published: 0, settled: ['nack'] },
    );
    expect(warnings).toHaveLength(handle ? 0 : 1);
  });
});
