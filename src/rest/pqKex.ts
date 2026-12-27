// CONTRACT.md §6.2 (contract 1.70) — post-quantum key exchange — and the
// §6.3 (contract 1.73) TLS 1.3 floor that rides on the same TLS options.
//
// Every TLS connection this SDK opens itself offers the hybrid group
// `X25519MLKEM768` first, then (contract 1.75, §6.2 rule 7)
// `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, then the classical groups —
// whenever the OpenSSL inside this Node runtime has it (OpenSSL >= 3.5: Node
// 22.20+, 24.5+, 26). Below that floor nothing is configured and nothing fails:
// the connection negotiates classically and the capability query reports
// `false`.
//
// Rule 3: only the agents, secure contexts and socket options this SDK builds
// are configured. Nothing here touches `tls.DEFAULT_ECDH_CURVE`,
// `https.globalAgent`, `OPENSSL_CONF` or any other process-global TLS state.
//
// This module is shared with the browser-safe `.`/`/rest` entries, so it never
// imports a Node builtin statically; `node:tls` is reached lazily off
// `process`, exactly as `session.ts` does for `node:https`.

/** The IANA `NamedGroup` name of the hybrid post-quantum group (`0x11EC`) this SDK offers first (CONTRACT.md §6.2). */
export const POST_QUANTUM_KEX_GROUP = 'X25519MLKEM768';

/**
 * The hybrid groups in the default order, then the classical ones: X25519 as
 * the fallback, P-256, P-384, and the rest of OpenSSL's own default list, which
 * an explicit list would otherwise drop. Pure ML-KEM is never offered.
 */
const DEFAULT_ORDER = [
  POST_QUANTUM_KEX_GROUP,
  'SecP256r1MLKEM768',
  'SecP384r1MLKEM1024',
  'X25519',
  'P-256',
  'P-384',
  'P-521',
  'X448',
  'ffdhe2048',
  'ffdhe3072',
];

/** §6.2 rule 8: the order under `preferStrongestKex`. */
const STRONGEST_ORDER = ['SecP384r1MLKEM1024', POST_QUANTUM_KEX_GROUP, ...DEFAULT_ORDER.filter(
  (group) => group !== 'SecP384r1MLKEM1024' && group !== POST_QUANTUM_KEX_GROUP,
)];

/**
 * Per transport, whether a connection this SDK opens will offer
 * `X25519MLKEM768` in this runtime, as configured (CONTRACT.md §6.2 rule 4).
 */
export interface PostQuantumKexAvailability {
  /** REST (axios over Node's `https`), including the JWKS fetch when it carries `customCa` / a client identity. */
  readonly rest: boolean;
  /** gRPC (`@grpc/grpc-js` over Node's `tls`). */
  readonly grpc: boolean;
  /** AMQP (`amqplib` over Node's `tls`), for connections this SDK dials from an `amqps://` URL. */
  readonly amqp: boolean;
}

type TlsModule = typeof import('node:tls');

/** `node:tls`, or `undefined` where there is none (a browser, or a Node too old to load it from this build). */
function loadNodeTls(): TlsModule | undefined {
  if (typeof process === 'undefined' || typeof process.versions?.node !== 'string') return undefined;
  const getBuiltinModule = (process as unknown as { getBuiltinModule?: (moduleId: string) => unknown })
    .getBuiltinModule;
  try {
    if (typeof getBuiltinModule === 'function') return getBuiltinModule.call(process, 'node:tls') as TlsModule;
    // CommonJS build on a Node without getBuiltinModule; in the ESM build this is the throwing shim.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require('node:tls') as TlsModule;
  } catch {
    return undefined;
  }
}

/**
 * The OpenSSL group list for `tlsMod`: the groups of the order it accepts, or
 * `undefined` when it lacks `X25519MLKEM768` (OpenSSL before 3.5) and so is
 * left at its default. Each group is probed by building a secure context:
 * local, no socket, no I/O.
 *
 * A `*` marks a group the ClientHello carries a key share for: the first one,
 * `X25519MLKEM768`, and X25519, so an X25519-only server answers without a
 * `HelloRetryRequest` (§6.2 rule 1).
 *
 * @internal exported for the fallback test only.
 */
export function probePqEcdhCurve(
  tlsMod: Pick<TlsModule, 'createSecureContext'> | undefined,
  preferStrongest = false,
): string | undefined {
  if (tlsMod === undefined) return undefined;
  const accepts = (ecdhCurve: string): boolean => {
    try {
      tlsMod.createSecureContext({ ecdhCurve });
      return true;
    } catch {
      return false;
    }
  };
  if (!accepts(POST_QUANTUM_KEX_GROUP)) return undefined;
  const groups = (preferStrongest ? STRONGEST_ORDER : DEFAULT_ORDER).filter(accepts);
  const list = groups
    .map((g, i) => (i === 0 || g === POST_QUANTUM_KEX_GROUP || g === 'X25519' ? `*${g}` : g))
    .join(':');
  return accepts(list) ? list : undefined;
}

const probedCurves = new Map<boolean, string | undefined>();

/**
 * The group list to hand to a TLS context this SDK builds, or `undefined` when
 * the runtime's OpenSSL cannot offer the hybrid group — then the context is
 * left at Node's default and negotiates classically. Probed once per process.
 *
 * @internal
 */
export function pqEcdhCurve(preferStrongest = false): string | undefined {
  if (!probedCurves.has(preferStrongest)) {
    probedCurves.set(preferStrongest, probePqEcdhCurve(loadNodeTls(), preferStrongest));
  }
  return probedCurves.get(preferStrongest);
}

/**
 * The group list as a `tls` option object, ready to spread into
 * `createSecureContext` / `tls.connect` / `https.Agent` options; empty when
 * the runtime cannot offer the hybrid group.
 *
 * @internal
 */
export function pqTlsOption(preferStrongest = false): { ecdhCurve?: string } {
  const curve = pqEcdhCurve(preferStrongest);
  return curve === undefined ? {} : { ecdhCurve: curve };
}

/**
 * CONTRACT.md §6.3 (contract 1.73): the minimum protocol version of every TLS
 * connection this SDK opens itself. TLS 1.2 and older are never offered, and
 * no option lowers it.
 *
 * @internal
 */
export const TLS_MIN_VERSION = 'TLSv1.3';

/**
 * The options every TLS context, agent and socket this SDK builds is given:
 * the §6.3 floor plus, where the runtime has it, the §6.2 hybrid-first group
 * list (`preferStrongest`: §6.2 rule 8's order). Per connection, never `tls.DEFAULT_MIN_VERSION` (§6.3 rule 2). Goes
 * into the secure context itself when one is built: `tls.connect` ignores a
 * separate `minVersion`/`ecdhCurve` next to a `secureContext`.
 *
 * @internal
 */
export function sdkTlsOptions(preferStrongest = false): { minVersion: typeof TLS_MIN_VERSION; ecdhCurve?: string } {
  return { minVersion: TLS_MIN_VERSION, ...pqTlsOption(preferStrongest) };
}

/** Whether this runtime is a Node with `node:tls`, i.e. whether the SDK owns the TLS stack (§6.3 rule 4). @internal */
export function nodeTlsAvailable(): boolean {
  return loadNodeTls() !== undefined;
}

/**
 * Whether a context carrying {@link pqTlsOption} actually offers the group
 * right now: the hybrid group exists only in TLS 1.3, and the SDK leaves the
 * protocol ceiling at Node's `tls.DEFAULT_MAX_VERSION`, which an application
 * can lower process-wide.
 *
 * @internal
 */
export function pqOfferedNow(): boolean {
  if (pqEcdhCurve() === undefined) return false;
  const tlsMod = loadNodeTls();
  return tlsMod !== undefined && tlsMod.DEFAULT_MAX_VERSION === 'TLSv1.3';
}

/**
 * CONTRACT.md §6.2 rule 4: per TLS transport this SDK ships, whether the
 * connections the SDK opens itself will offer `X25519MLKEM768` in this
 * runtime, as configured. Derived from the runtime's own OpenSSL (a local
 * secure-context probe) and its TLS 1.3 ceiling; performs no network I/O.
 *
 * All three are `false` in a browser — the platform owns TLS there and the
 * SDK cannot establish what it offers — and on a Node whose OpenSSL predates
 * 3.5. For a specific REST client (which may have been handed a caller-built
 * session), ask the client: {@link AxiamClient.postQuantumKexAvailable}.
 * An AMQP channel the caller opened and passed in (`createAuthzRequester`) is
 * the caller's connection and is not covered by `amqp`.
 */
export function postQuantumKexAvailable(): PostQuantumKexAvailability {
  const offered = pqOfferedNow();
  return { rest: offered, grpc: offered, amqp: offered };
}

// --- SDK-built REST agents and the group they negotiated (rule 5) ----------

/** Every HTTPS agent this SDK built; the caller's are never in here. */
const sdkAgents = new WeakSet<object>();
/** The subset built with the hybrid-first group list. */
const pqAgents = new WeakSet<object>();
/** The group the most recent recorded REST connection of each session's axios instance negotiated. */
const negotiatedGroups = new WeakMap<object, string>();

interface EphemeralKeyInfoSocket {
  getEphemeralKeyInfo(): { type?: string; name?: string; size?: number } | object | null;
}

/** §6.2 rule 5: what a connection reads as when the runtime does not name its group. */
const UNKNOWN_GROUP = 'unknown';

const OPENSSL_TO_NAMED_GROUP: Record<string, string> = {
  X25519: 'x25519',
  X448: 'x448',
  prime256v1: 'secp256r1',
  secp384r1: 'secp384r1',
  secp521r1: 'secp521r1',
};

/**
 * The `NamedGroup` name (CONTRACT.md §6.2 rule 5) a connected client TLS
 * socket negotiated, or `"unknown"` when the runtime does not name it.
 *
 * Node reports the ephemeral key through `getEphemeralKeyInfo()`, which names
 * classical groups (`X25519`, `prime256v1`, ...) by their OpenSSL names. An
 * ML-KEM hybrid it names as the contract does (Node 26: `X25519MLKEM768`, ...),
 * or not at all: Node 22 returns an empty object. The SDK offers three hybrids,
 * so an empty report does not say which one it is.
 *
 * @internal
 */
export function negotiatedGroupOf(socket: EphemeralKeyInfoSocket): string {
  let info: { type?: string; name?: string; size?: number };
  try {
    info = (socket.getEphemeralKeyInfo() ?? {}) as { type?: string; name?: string; size?: number };
  } catch {
    return UNKNOWN_GROUP;
  }
  if (typeof info.name === 'string' && info.name !== '') {
    return OPENSSL_TO_NAMED_GROUP[info.name] ?? info.name;
  }
  if (info.type === 'DH' && typeof info.size === 'number') return `ffdhe${info.size}`;
  return UNKNOWN_GROUP;
}

/**
 * Register an `https.Agent` (or `HttpsCookieAgent`) this SDK just built —
 * `offersHybrid` when it was given the hybrid-first list — so the client can
 * tell its own agents from a caller's. The agent itself is not modified.
 *
 * @internal
 */
export function registerSdkAgent<T extends object>(agent: T, offersHybrid: boolean): T {
  sdkAgents.add(agent);
  if (offersHybrid) pqAgents.add(agent);
  return agent;
}

/**
 * Record, against `owner` (the session's axios instance), the group the TLS
 * socket behind a finished request negotiated — read from the request's own
 * socket after the response, so no agent or socket is wrapped. Requests sent
 * through an agent this SDK did not build are not recorded, nor is one that
 * failed (`answered` is false) before its handshake finished: `authorized` is
 * true from then on, also after the socket closed.
 *
 * @internal
 */
export function recordNegotiatedGroup(owner: object, agent: unknown, request: unknown, answered: boolean): void {
  if (typeof agent !== 'object' || agent === null || !sdkAgents.has(agent)) return;
  const socket = (request as { socket?: unknown } | null | undefined)?.socket as
    | (Partial<EphemeralKeyInfoSocket> & { authorized?: boolean })
    | null
    | undefined;
  if (typeof socket?.getEphemeralKeyInfo !== 'function') return;
  if (!answered && socket.authorized !== true) return;
  // `"unknown"` replaces an earlier name: the answer describes the latest connection.
  negotiatedGroups.set(owner, negotiatedGroupOf(socket as EphemeralKeyInfoSocket));
}

/** @internal The group the most recent recorded REST connection of `owner` negotiated. */
export function negotiatedGroupFor(owner: object): string | undefined {
  return negotiatedGroups.get(owner);
}

/** @internal Whether `agent` is one this SDK built to offer the hybrid group. */
export function agentOffersPq(agent: unknown): boolean {
  return typeof agent === 'object' && agent !== null && pqAgents.has(agent);
}
