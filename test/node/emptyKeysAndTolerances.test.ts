// Contract 1.75 draft, group D: an empty signing key or webhook secret is refused (§8 rule 1,
// §13), a token without a subject is refused (§10.1 rule 13), and a tolerance that is not finite
// is never used (§10.1).

import { createHmac, randomUUID } from 'node:crypto';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { CompactSign, exportJWK, generateKeyPair } from 'jose';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

const connect = vi.hoisted(() =>
  vi.fn(async () => {
    throw new Error('dialled');
  }),
);
vi.mock('amqplib', () => ({ default: { connect }, connect }));

import {
  consume,
  reactorReplySignatureValid,
  reactorServe,
  Sensitive,
  signPayload,
  signReactorReply,
  verifyAndDispatch,
  verifyEvent,
  verifyPayload,
  allow,
} from '../../src/amqp/index.js';
import { AuthError } from '../../src/core/index.js';
import { ValidationError } from '../../src/management/errors.js';
import { verifyDpopProof, InMemoryJtiStore } from '../../src/node/dpop.js';
import { createJwksVerifier, createVerifier, JWKS_PATH } from '../../src/node/jwks.js';
import { createOidcClient, createNodeSession } from '../../src/node/index.js';
import { RevocationFeed } from '../../src/node/revocationFeed.js';
import { verifyWebhook, WebhookVerifyError } from '../../src/node/webhook.js';

const EMPTY = Buffer.alloc(0);
const KEY = Buffer.from('k');
const TENANT = '99999999-9999-9999-9999-999999999999';
const NOT_FINITE = [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY];
const OPTS = { tenantId: TENANT, eventType: 'AuthzRequest' } as const;
const msg = { content: Buffer.from('{}'), fields: {}, properties: {} } as never;
const channel = { consume: async () => ({}), ack: () => {}, nack: () => {} };

describe('§8 rule 1: an empty signing key', () => {
  const reply = { tenant_id: TENANT, hmac_signature: 'aa' } as never;
  it.each([
    ['signPayload', () => signPayload(EMPTY, KEY)],
    ['verifyPayload', () => verifyPayload(EMPTY, KEY, 'aa')],
    ['signReactorReply', () => signReactorReply(reply, EMPTY)],
    ['reactorReplySignatureValid', () => reactorReplySignatureValid(reply, EMPTY)],
    ['reactorReplySignatureValid without a signature', () => reactorReplySignatureValid({} as never, EMPTY)],
    ['verifyEvent', () => verifyEvent({}, EMPTY)],
  ])('%s refuses it', (_n, call) => {
    expect(call).toThrow(/signing key is empty/);
  });

  it.each([
    ['verifyAndDispatch', (key: Sensitive<Buffer>) => verifyAndDispatch(channel, msg, key.expose(), async () => {}, OPTS)],
    ['consume', (key: Sensitive<Buffer>) => consume('amqps://broker.test', 'q', key, async () => {}, OPTS)],
    [
      'reactorServe',
      (key: Sensitive<Buffer>) =>
        reactorServe({ amqpUrl: 'amqps://broker.test', tenantId: TENANT, reactorId: TENANT, signingKey: key }, () => allow()),
    ],
  ])('%s refuses it before connecting', async (_n, start) => {
    connect.mockClear();
    await expect(start(new Sensitive(EMPTY))).rejects.toThrow(/signing key is empty/);
    expect(connect).not.toHaveBeenCalled();
  });
});

const sign = (secret: string, t: number, body: string) =>
  `t=${t},v1=${createHmac('sha256', secret).update(`${t}.${body}`).digest('hex')}`;

describe('§13: the webhook secret and tolerance', () => {
  const now = 1_800_000_000;

  it.each(['', undefined])('refuses the secret %s although the delivery is signed with the empty key', (secret) => {
    const run = () => verifyWebhook(new Sensitive(secret as string), sign('', now, '{}'), '{}', { now });
    expect(run).toThrow(WebhookVerifyError);
    expect(run).toThrow(/secret is empty/);
  });

  it.each(NOT_FINITE)('refuses a tolerance of %s', (tolerance) => {
    expect(() => verifyWebhook(new Sensitive('s'), sign('s', 0, '{}'), '{}', { now, tolerance })).toThrow(
      ValidationError,
    );
  });

  it('refuses an old delivery when now is NaN', () => {
    expect(() => verifyWebhook(new Sensitive('s'), sign('s', 0, '{}'), '{}', { now: Number.NaN })).toThrow(
      WebhookVerifyError,
    );
  });
});

describe('AMQP freshness windows', () => {
  const event = () => {
    const body = { tenant_id: TENANT, key_version: 2, nonce: randomUUID(), issued_at: '2000-01-01T00:00:00Z', hmac_signature: null as string | null };
    body.hmac_signature = signPayload(KEY, Buffer.from(JSON.stringify(body)));
    return body;
  };

  it.each(NOT_FINITE)('a skew of %s is refused by every entry point', async (skewMs) => {
    connect.mockClear();
    expect(() => verifyEvent(event(), KEY, Date.now(), skewMs)).toThrow(/skewMs/);
    await expect(verifyAndDispatch(channel, msg, KEY, async () => {}, { ...OPTS, skewMs })).rejects.toThrow(/skewMs/);
    await expect(consume('amqps://broker.test', 'q', new Sensitive(KEY), async () => {}, { ...OPTS, skewMs })).rejects.toThrow(/skewMs/);
    await expect(
      reactorServe(
        { amqpUrl: 'amqps://broker.test', tenantId: TENANT, reactorId: TENANT, signingKey: new Sensitive(KEY), skewMs },
        () => allow(),
      ),
    ).rejects.toThrow(/skewMs/);
    expect(connect).not.toHaveBeenCalled();
  });
});

describe('DPoP and other caller-supplied times', () => {
  const options = { httpMethod: 'GET', httpUri: 'https://rs.test/x', accessToken: 'a.b.c', jtiStore: new InMemoryJtiStore() };

  it.each(NOT_FINITE)('refuses a DPoP leeway of %s', async (leewaySeconds) => {
    await expect(verifyDpopProof('p', { ...options, leewaySeconds })).rejects.toThrow(ValidationError);
  });

  it.each(NOT_FINITE)('refuses a revocation feed poll interval of %s', (pollIntervalMs) => {
    expect(() => new RevocationFeed('https://axiam.test', { pollIntervalMs })).toThrow(ValidationError);
  });

  it.each(NOT_FINITE)('refuses a discovery TTL of %s', (discoveryTtlMs) => {
    const session = createNodeSession({ baseUrl: 'https://axiam.test', tenantId: TENANT });
    expect(() => createOidcClient(session, { clientId: 'c', discoveryTtlMs })).toThrow(ValidationError);
  });

  it.each(NOT_FINITE)('refuses a decision memo TTL of %s', (decisionMemoTtlMs) => {
    expect(() => createNodeSession({ baseUrl: 'https://axiam.test', tenantId: TENANT, decisionMemoTtlMs })).toThrow(
      /decisionMemoTtlMs/,
    );
  });
});

describe('signed claims', () => {
  const server = setupServer();
  const BASE = 'https://axiam-claims.test';
  let privateKey: CryptoKey;
  beforeAll(async () => {
    const pair = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
    privateKey = pair.privateKey;
    const jwk = { ...(await exportJWK(pair.publicKey)), kid: 'k1', alg: 'EdDSA' };
    server.use(http.get(`${BASE}${JWKS_PATH}`, () => HttpResponse.json({ keys: [jwk] })));
    server.listen();
  });
  afterAll(() => server.close());

  /** Sign `json` as it is written, so that 1e400 reaches the verifier as Infinity. */
  const token = (json: string) =>
    new CompactSign(new TextEncoder().encode(json)).setProtectedHeader({ alg: 'EdDSA', kid: 'k1' }).sign(privateKey);
  const access = async (json: string) =>
    createVerifier(BASE).verifyAccessToken(await token(json), { expectedTenantId: 't', acceptAnyTenantAudience: true });

  it.each([
    ['no sub', ''],
    ['an empty sub', '"sub":"",'],
    ['a numeric sub', '"sub":7,'],
    ['a null sub', '"sub":null,'],
  ])('an access token with %s is refused', async (_n, sub) => {
    await expect(access(`{${sub}"tenant_id":"t","exp":4000000000}`)).rejects.toThrow(AuthError);
  });

  it.each([
    ['exp', '"exp":1e400'],
    ['iat', '"exp":4000000000,"iat":1e400'],
    ['nbf', '"exp":4000000000,"nbf":-1e400'],
  ])('an access token whose %s is not finite is refused', async (_n, claim) => {
    await expect(access(`{"sub":"u","tenant_id":"t",${claim}}`)).rejects.toThrow(AuthError);
  });

  it('an ID token whose exp is not finite is refused', async () => {
    const id = await token('{"sub":"u","iss":"i","aud":"c","iat":1,"exp":1e400}');
    await expect(
      createJwksVerifier(`${BASE}${JWKS_PATH}`).verifyIdToken(id, { issuer: 'i', clientId: 'c' }),
    ).rejects.toThrow(AuthError);
  });
});
