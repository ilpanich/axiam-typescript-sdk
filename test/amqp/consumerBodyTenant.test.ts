// CONTRACT.md §8, "The body names the consumer's tenant" (contract 1.76): every holder of a tenant's
// subkey can sign, so a correctly signed body naming another tenant is refused as `malformed`, before
// its nonce is recorded.

import { randomBytes, randomUUID } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import type { ConsumeMessage } from 'amqplib';
import { signPayload } from '../../src/amqp/hmac.js';
import { consume, InMemoryNonceStore, verifyAndDispatch, type ConsumeChannel, type NonceStore } from '../../src/amqp/consumer.js';
import { Sensitive } from '../../src/core/index.js';

const KEY = randomBytes(32);
// Hex letters, so that upper and lower case differ.
const TENANT = 'abcdefab-cdef-4bcd-afab-cdefabcdefab';

const body = (tenantId: string, nonce: string): Buffer => {
  const canonical = JSON.stringify({
    correlation_id: randomUUID(),
    tenant_id: tenantId,
    subject_id: randomUUID(),
    action: 'documents:read',
    resource_id: randomUUID(),
    key_version: 2,
    nonce,
    issued_at: new Date().toISOString(),
  });
  const mac = signPayload(KEY, Buffer.from(canonical, 'utf8'));
  return Buffer.from(`${canonical.slice(0, -1)},"hmac_signature":"${mac}"}`, 'utf8');
};

async function deliver(content: Buffer, tenantId: string, nonceStore: NonceStore) {
  const channel = { consume: vi.fn(), ack: vi.fn(), nack: vi.fn() } satisfies ConsumeChannel;
  const handler = vi.fn(async (_e: Record<string, unknown>) => {});
  const warn = vi.fn();
  const msg = { content, fields: { exchange: '', routingKey: 'q' }, properties: {} } as unknown as ConsumeMessage;
  await verifyAndDispatch(channel, msg, KEY, handler, { tenantId, eventType: 'AuthzRequest', nonceStore, logger: { warn } });
  return { channel, handler, warn };
}

describe('the body names the consumer tenant', () => {
  it.each([randomUUID(), 'not-a-uuid'])('a signed body of tenant %s is malformed and spends no nonce', async (other) => {
    const store = new InMemoryNonceStore();
    const nonce = randomUUID();

    const refused = await deliver(body(other, nonce), TENANT, store);
    expect(refused.handler).not.toHaveBeenCalled();
    expect(refused.channel.ack).not.toHaveBeenCalled();
    expect(refused.channel.nack).toHaveBeenCalledExactlyOnceWith(expect.anything(), false, false);
    expect(refused.warn).toHaveBeenCalledOnce();
    expect(refused.warn.mock.calls[0][2]).toMatchObject({ reason: 'malformed', tenantId: TENANT });

    const accepted = await deliver(body(TENANT, nonce), TENANT, store);
    expect(accepted.handler).toHaveBeenCalledOnce();
    expect(accepted.channel.ack).toHaveBeenCalledOnce();
  });

  it('compares the two as UUIDs, not as strings', async () => {
    const { handler, warn } = await deliver(body(TENANT, randomUUID()), TENANT.toUpperCase(), new InMemoryNonceStore());
    expect(warn).not.toHaveBeenCalled();
    expect(handler).toHaveBeenCalledOnce();
  });

  it('refuses a configured tenant that is not a UUID when the consumer starts', async () => {
    // Refused before the URL is even dialled: the port is closed.
    await expect(
      consume('amqps://127.0.0.1:1', 'q', new Sensitive(KEY), async () => {}, { tenantId: 'tenant-1', eventType: 'AuthzRequest' }),
    ).rejects.toThrow(/tenantId.*not a UUID/);
    await expect(deliver(body(TENANT, randomUUID()), 'tenant-1', new InMemoryNonceStore())).rejects.toThrow(/not a UUID/);
  });
});
