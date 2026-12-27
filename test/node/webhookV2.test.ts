// verifyWebhook, signature v2 (CONTRACT.md §13, contract 1.75). The vectors in
// testdata/ are the shared ones, copied unchanged.
import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { Sensitive } from '../../src/core/sensitive.js';
import { verifyWebhook, WebhookVerifyError } from '../../src/node/webhook.js';

interface Vector {
  name: string;
  secret: string;
  now: number;
  require_v2: boolean;
  signature_header: string;
  delivery_header: string | null;
  event_header: string | null;
  body_hex: string;
  expect: 'accept' | 'reject';
  signed_by: 'v1' | 'v2' | null;
}

const { cases, tolerance_secs } = JSON.parse(
  readFileSync(new URL('../../testdata/webhook-signature-vectors.json', import.meta.url), 'utf8'),
) as { cases: Vector[]; tolerance_secs: number };

const run = (v: Vector, header = v.signature_header) =>
  verifyWebhook(new Sensitive(v.secret), header, Buffer.from(v.body_hex, 'hex'), {
    now: v.now,
    tolerance: tolerance_secs,
    requireV2: v.require_v2,
    deliveryId: v.delivery_header ?? undefined,
    eventType: v.event_header ?? undefined,
  });

const vector = (name: string): Vector => cases.find((c) => c.name === name)!;

describe('webhook signature v2: shared vectors', () => {
  it('has all 40 cases', () => expect(cases).toHaveLength(40));

  it.each(cases.map((c) => [c.name, c] as const))('%s', (_name, v) => {
    if (v.expect === 'reject') {
      expect(() => run(v)).toThrow(WebhookVerifyError);
      return;
    }
    const result = run(v);
    expect(result.signatureVersion).toBe(v.signed_by);
    if (v.signed_by === 'v2') {
      expect(result.deliveryId).toBe(v.delivery_header);
      expect(result.event).toBe(v.event_header);
    } else {
      expect(result.deliveryId).toBeUndefined();
      expect(result.event).toBe('user.created');
    }
  });
});

describe('webhook signature v2: further cases', () => {
  const mixed = vector('mixed');
  const [t, v1, v2] = mixed.signature_header.split(',');
  const wrongV1 = `v1=${'00'.repeat(32)}`;
  const wrongV2 = `v2=${'00'.repeat(64)}`;

  it('accepts when only the second of two v1 matches', () => {
    const only1 = vector('v1_only_default');
    expect(run(only1, `${t},${wrongV1},${v1}`).signatureVersion).toBe('v1');
  });

  it('accepts when only the second of two v2 matches', () => {
    expect(run(mixed, `${t},${v1},${wrongV2},${v2}`).signatureVersion).toBe('v2');
  });

  it('a v1 or v2 that does not decode does not stop the others', () => {
    expect(run(mixed, `${t},${v1},v2=zz,v2=ab,${v2}`).signatureVersion).toBe('v2');
    expect(run(vector('v1_only_default'), `${t},v1=zz,${v1}`).signatureVersion).toBe('v1');
  });

  it.each([
    ['', 'user.created'],
    ['a b', 'user.created'],
    ['x'.repeat(129), 'user.created'],
    [mixed.delivery_header!, ''],
    [mixed.delivery_header!, 'x'.repeat(256)],
    [mixed.delivery_header!, 'user.créated'],
  ])('refuses delivery id %j with event type %j although v1 matches', (delivery, event) => {
    expect(() => run({ ...mixed, delivery_header: delivery, event_header: event })).toThrow(
      WebhookVerifyError,
    );
  });

  it('checks v1 when only one of the two header values is given', () => {
    const result = run({ ...mixed, event_header: null });
    expect(result.signatureVersion).toBe('v1');
    expect(result.deliveryId).toBeUndefined();
  });

  it('refuses a "t" that is not digits only', () => {
    expect(() => run(mixed, `t=-1,${v1},${v2}`)).toThrow(WebhookVerifyError);
  });

  it('takes a "t" up to the signed 64-bit maximum, and none above it', () => {
    const at = (t: string) => {
      const v1 = createHmac('sha256', mixed.secret).update(`${t}.`).update(Buffer.from(mixed.body_hex, 'hex')).digest('hex');
      return () => run({ ...mixed, now: Number(t) }, `t=${t},v1=${v1}`);
    };
    expect(at('9223372036854775807')().signatureVersion).toBe('v1');
    expect(at('9223372036854775808')).toThrow(WebhookVerifyError);
  });

  it('removes spaces and tabs only', () => {
    expect(run(mixed, `\t${t}\t, ${v2} `).signatureVersion).toBe('v2');
    expect(() => run(mixed, `\u00a0${t},${v1},${v2}`)).toThrow(WebhookVerifyError);
  });

  it('never names the expected signature or the secret', () => {
    const body = Buffer.from(mixed.body_hex, 'hex');
    const expected = [
      createHmac('sha256', mixed.secret).update(`${mixed.now}.`).update(body).digest('hex'),
      v2!.slice(3),
    ];
    for (const header of [`${t},${wrongV1}`, `${t},${v1},${wrongV2}`]) {
      let thrown: unknown;
      try {
        run(mixed, header);
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeInstanceOf(WebhookVerifyError);
      const text = `${String(thrown)} ${JSON.stringify(thrown)} ${(thrown as Error).stack}`;
      for (const secret of [...expected, mixed.secret]) expect(text).not.toContain(secret);
    }
  });
});
