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
  negotiatedGroupFor,
  negotiatedGroupOf,
  pqEcdhCurve,
  postQuantumKexAvailable,
  probePqEcdhCurve,
  recordNegotiatedGroup,
  registerSdkAgent,
} from '../../src/rest/pqKex.js';
import { buildAmqpConnectOptions } from '../../src/amqp/transport.js';
import { grpcSecureContextOptions } from '../../src/grpc/client.js';
import * as root from '../../src/index.js';

const OPTIONS = { baseUrl: 'https://axiam.test', tenantSlug: 'acme' };

describe('§6.2 runtime probe', () => {
  /** A TLS library that has every group. */
  const all = { createSecureContext: () => ({}) } as never;
  const names = (list: string | undefined) => list!.split(':').map((g) => g.replace(/^\*/, ''));

  it('offers the three hybrids first, X25519 next, and keeps the default classical groups', () => {
    expect(names(probePqEcdhCurve(all))).toEqual([
      'X25519MLKEM768',
      'SecP256r1MLKEM768',
      'SecP384r1MLKEM1024',
      'X25519',
      'P-256',
      'P-384',
      'P-521',
      'X448',
      'ffdhe2048',
      'ffdhe3072',
    ]);
    expect(names(probePqEcdhCurve(all, true)).slice(0, 3)).toEqual([
      'SecP384r1MLKEM1024',
      'X25519MLKEM768',
      'SecP256r1MLKEM768',
    ]);
  });

  it('leaves out a group the TLS library lacks', () => {
    const lacking = {
      createSecureContext: ({ ecdhCurve }: { ecdhCurve: string }) => {
        if (ecdhCurve.includes('SecP')) throw new Error('unknown group');
        return {};
      },
    };
    const groups = names(probePqEcdhCurve(lacking as never, true));
    expect(groups.slice(0, 2)).toEqual(['X25519MLKEM768', 'X25519']);
    expect(groups.join()).not.toContain('SecP');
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
    expect(negotiatedGroupOf(socket({ type: 'ECDH', name: 'X25519', size: 253 }))).toBe('x25519');
    expect(negotiatedGroupOf(socket({ type: 'ECDH', name: 'prime256v1', size: 256 }))).toBe('secp256r1');
    expect(negotiatedGroupOf(socket({ type: 'ECDH', name: 'secp384r1', size: 384 }))).toBe('secp384r1');
    expect(negotiatedGroupOf(socket({ type: 'DH', size: 2048 }))).toBe('ffdhe2048');
  });

  it.each(['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'])('keeps the name Node 26 gives %s', (name) => {
    expect(negotiatedGroupOf(socket({ type: 'TLSGroup', name }))).toBe(name);
  });

  it('does not guess a hybrid group: Node 22 reports an empty object for all three', () => {
    expect(negotiatedGroupOf(socket({}))).toBe('unknown');
    expect(negotiatedGroupOf(socket(null, null))).toBe('unknown');
    expect(negotiatedGroupOf({ getEphemeralKeyInfo: () => { throw new Error('gone'); } })).toBe('unknown');
  });

  describe('describes the latest connection', () => {
    const agent = registerSdkAgent({}, true);
    const X25519 = { type: 'ECDH', name: 'X25519', size: 253 };
    const tlsSocket = (info: object | null, authorized = true) => ({ ...socket(info), authorized });

    it('is undefined before a connection, "unknown" replaces a name, and a name "unknown"', () => {
      const owner = {};
      expect(negotiatedGroupFor(owner)).toBeUndefined();
      recordNegotiatedGroup(owner, agent, { socket: tlsSocket(X25519) }, true);
      expect(negotiatedGroupFor(owner)).toBe('x25519');
      recordNegotiatedGroup(owner, agent, { socket: tlsSocket({}) }, true);
      expect(negotiatedGroupFor(owner)).toBe('unknown');
      recordNegotiatedGroup(owner, agent, { socket: tlsSocket(X25519) }, true);
      expect(negotiatedGroupFor(owner)).toBe('x25519');
    });

    it('a request that failed before its handshake finished is no connection', () => {
      const owner = {};
      recordNegotiatedGroup(owner, agent, { socket: tlsSocket({}, false) }, false);
      expect(negotiatedGroupFor(owner)).toBeUndefined();
      recordNegotiatedGroup(owner, agent, { socket: tlsSocket(X25519) }, true);
      recordNegotiatedGroup(owner, agent, { socket: tlsSocket(null, false) }, false);
      expect(negotiatedGroupFor(owner)).toBe('x25519');
    });

    it('a request that failed after its handshake is one', () => {
      const owner = {};
      recordNegotiatedGroup(owner, agent, { socket: tlsSocket(null) }, false);
      expect(negotiatedGroupFor(owner)).toBe('unknown');
    });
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
    // §6.3 builds the agent whatever the runtime's OpenSSL; it carries the group list where it can.
    const agent = client.session.axios.defaults.httpsAgent as https.Agent;
    expect(agent).toBeInstanceOf(https.Agent);
    expect(agent).not.toBe(https.globalAgent);
    expect((agent.options as { ecdhCurve?: string }).ecdhCurve).toBe(expected);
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
