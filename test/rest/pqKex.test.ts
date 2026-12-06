// CONTRACT.md §6.2 (contract 1.70) — the pieces of the post-quantum key
// exchange support that need no server: the runtime probe and its fallback,
// the negotiated-group naming, what each transport's SDK-built TLS options
// carry, and that a caller-built session is neither modified nor reported as
// offering the group. The handshake tests are in test/node/pqKex.test.ts.

import https from 'node:https';
import axios from 'axios';
import { describe, expect, it } from 'vitest';
import { AxiamClient } from '../../src/rest/client.js';
import { SharedSession } from '../../src/rest/session.js';
import {
  negotiatedGroupOf,
  PQ_ECDH_CURVE,
  pqEcdhCurve,
  postQuantumKexAvailable,
  probePqEcdhCurve,
} from '../../src/rest/pqKex.js';
import { buildAmqpConnectOptions } from '../../src/amqp/transport.js';
import { grpcSecureContextOptions } from '../../src/grpc/client.js';
import * as root from '../../src/index.js';

const OPTIONS = { baseUrl: 'https://axiam.test', tenantSlug: 'acme' };

describe('§6.2 runtime probe', () => {
  it('offers the hybrid group first, X25519 second, and keeps P-256', () => {
    expect(PQ_ECDH_CURVE.split(':').map((g) => g.replace(/^\*/, ''))).toEqual([
      'X25519MLKEM768',
      'X25519',
      'P-256',
      'P-384',
      'P-521',
    ]);
  });

  it('falls back silently where the TLS library refuses the group (OpenSSL < 3.5)', () => {
    const refusing = {
      createSecureContext: () => {
        throw new Error('Failed to set ECDH curve');
      },
    };
    expect(probePqEcdhCurve(refusing as never)).toBeUndefined();
    expect(probePqEcdhCurve(undefined)).toBeUndefined();
  });

  it('accepts the group where the TLS library builds the context', () => {
    expect(probePqEcdhCurve({ createSecureContext: () => ({}) } as never)).toBe(PQ_ECDH_CURVE);
  });

  it('agrees with what this runtime actually reports', () => {
    const answer = postQuantumKexAvailable();
    const offered = pqEcdhCurve() !== undefined;
    expect(answer.rest).toBe(offered);
    expect(answer.grpc).toBe(offered);
    expect(answer.amqp).toBe(offered);
    // Exported from the root entry under the naming-map name.
    expect(root.postQuantumKexAvailable()).toEqual(answer);
    expect(root.POST_QUANTUM_KEX_GROUP).toBe('X25519MLKEM768');
  });
});

describe('§6.2 negotiated group naming (rule 5)', () => {
  const socket = (info: object | null, protocol: string | null = 'TLSv1.3') => ({
    getEphemeralKeyInfo: () => info,
    getProtocol: () => protocol,
  });

  it('maps OpenSSL names to NamedGroup names', () => {
    expect(negotiatedGroupOf(socket({ type: 'ECDH', name: 'X25519', size: 253 }), true)).toBe('x25519');
    expect(negotiatedGroupOf(socket({ type: 'ECDH', name: 'prime256v1', size: 256 }), true)).toBe('secp256r1');
    expect(negotiatedGroupOf(socket({ type: 'ECDH', name: 'secp384r1', size: 384 }), true)).toBe('secp384r1');
    expect(negotiatedGroupOf(socket({ type: 'DH', size: 2048 }), true)).toBe('ffdhe2048');
  });

  it('reads an unnamed TLS 1.3 key as the hybrid group only on a socket that offered it', () => {
    expect(negotiatedGroupOf(socket({}), true)).toBe('X25519MLKEM768');
    expect(negotiatedGroupOf(socket({}), false)).toBeUndefined();
    expect(negotiatedGroupOf(socket({}, 'TLSv1.2'), true)).toBeUndefined();
    expect(negotiatedGroupOf(socket(null, null), true)).toBeUndefined();
  });
});

describe('§6.2 SDK-built TLS options carry the group list, per transport', () => {
  const expected = pqEcdhCurve();

  it('AMQP: the socket options name the group list iff the runtime has it', () => {
    const opts = buildAmqpConnectOptions('amqps://broker.test');
    expect(opts?.ecdhCurve).toBe(expected);
  });

  it('gRPC: the secure-context options name the group list iff the runtime has it', () => {
    expect(grpcSecureContextOptions(undefined, undefined).ecdhCurve).toBe(expected);
  });

  it('REST: a default client in Node gets its own agent; https.globalAgent is left alone', () => {
    const globalOptions = JSON.stringify(https.globalAgent.options);
    const client = new AxiamClient(OPTIONS);
    const agent = client.session.axios.defaults.httpsAgent as https.Agent | undefined;
    if (expected === undefined) {
      expect(agent).toBeUndefined();
    } else {
      expect(agent).toBeInstanceOf(https.Agent);
      expect(agent).not.toBe(https.globalAgent);
      expect((agent!.options as { ecdhCurve?: string }).ecdhCurve).toBe(expected);
    }
    expect(JSON.stringify(https.globalAgent.options)).toBe(globalOptions);
  });
});

describe('§6.2 rule 3 — a caller-built session is the caller’s', () => {
  it('is not modified and reports rest: false', () => {
    const callerAgent = new https.Agent({ keepAlive: true });
    const before = JSON.stringify(callerAgent.options);
    const callerAxios = axios.create({ baseURL: OPTIONS.baseUrl, httpsAgent: callerAgent });
    const client = new AxiamClient(OPTIONS, new SharedSession(OPTIONS, callerAxios, 'acme'));
    expect(client.session.axios.defaults.httpsAgent).toBe(callerAgent);
    expect(JSON.stringify(callerAgent.options)).toBe(before);
    expect(client.postQuantumKexAvailable().rest).toBe(false);
    expect(client.negotiatedKeyExchangeGroup()).toBeUndefined();
    callerAgent.destroy();
  });
});
