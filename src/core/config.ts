// AxiamClientOptions — shared client configuration (CONTRACT.md §5/§6/§6.1).
//
// tenantSlug or tenantId is required at construction time per §5; there is
// no default tenant. customCa is the sole TLS escape hatch (§6) — there is
// no insecure/skip-verification option anywhere in this SDK.
//
// clientCert/clientKey (§6.1) configure a client identity for mutual TLS
// (mTLS). They NEVER relax server verification — they are an ADDITIVE client
// credential, kept on a separate code path from server-CA trust so CI's
// TLS-bypass lint gates are never tripped. mTLS is a Node-only capability
// (browsers cannot present a client certificate from JS); the browser build
// validates the PEM shape then ignores it, exactly as it already ignores
// customCa.

import { Sensitive } from './sensitive.js';
import type { TelemetryHook } from './telemetry.js';

/**
 * Configuration for {@link AxiamClient}, passed as its constructor's first
 * argument.
 *
 * @remarks
 * Either `tenantSlug` or `tenantId` MUST be provided — AXIAM is
 * multi-tenant and has no default tenant, so construction throws when both
 * are omitted (CONTRACT.md §5). `customCa` is the sole TLS escape hatch
 * (CONTRACT.md §6); there is no option to disable certificate verification.
 */
export interface AxiamClientOptions {
  /** Base URL of the AXIAM server, e.g. "https://iam.example.com". */
  baseUrl: string;
  /** Human-readable tenant identifier. At least one of tenantSlug/tenantId is required at runtime. */
  tenantSlug?: string;
  /** Tenant UUID. At least one of tenantSlug/tenantId is required at runtime. */
  tenantId?: string;
  /**
   * Human-readable organization identifier (CONTRACT.md §5). Optional at
   * construction, but the server REQUIRES an org context on login — a tenant
   * slug is only unique *within* an organization — so a client that omits both
   * `orgSlug` and `orgId` will fail login with a 400/401. Forwarded as
   * `org_slug` in the login body. Mutually exclusive with {@link orgId}
   * (if both are given, `orgId` wins, mirroring how `tenantSlug`/`tenantId`
   * resolve).
   */
  orgSlug?: string;
  /**
   * Organization UUID (CONTRACT.md §5). Optional at construction (see
   * {@link orgSlug}). When supplied it is forwarded as `org_id` on login and
   * used to build the `refresh` body; otherwise the resolved organization UUID
   * is decoded from the authenticated session's access-token `org_id` claim
   * after the first successful login. Mutually exclusive with {@link orgSlug}.
   */
  orgId?: string;
  /** PEM-encoded custom CA certificate, for self-signed/dev environments (§6). */
  customCa?: string;
  /**
   * §6.2 rule 8 (contract 1.75): offer `SecP384r1MLKEM1024` before
   * `X25519MLKEM768` on every TLS connection of this client (REST, the JWKS
   * fetch, gRPC clients built from its session). **Default `false`.** It is a
   * preference and cannot fail a handshake; it costs a larger first flight or one
   * more round trip. Node only; no effect in a browser or below OpenSSL 3.5. It
   * is not a FIPS mode. For AMQP, set `tls.preferStrongestKex`.
   */
  preferStrongestKex?: boolean;
  /**
   * Enable the CONTRACT.md §16 bounded read-only retry policy. **Default:
   * `true`.**
   *
   * Set `false` to make every operation exactly one attempt. That is the right
   * choice for a caller who owns their own retry layer — they know their
   * deadline and this SDK does not — but it is not a way to make failures
   * quieter: a transient `NetworkError` simply surfaces immediately.
   *
   * §16.1 permits this switch but forbids raising the attempt cap, base delay
   * or delay cap above the contract's values, so there is no knob for those:
   * eleven SDKs agreeing on one table is the point.
   */
  retryEnabled?: boolean;
  /**
   * Enable the CONTRACT.md §17 client-side decision memo, in milliseconds.
   * **Default: `0`, which means disabled** — not "cache for zero milliseconds".
   *
   * ## What you are accepting
   *
   * The staleness bound is this TTL, **in both directions**. A grant revoked on
   * the server can still read as allowed for up to the TTL, and a grant just
   * added can still read as denied for up to the TTL.
   *
   * **Reads-your-own-writes is not guaranteed.** An admin UI that grants a role
   * and immediately re-checks is the case that breaks, and it breaks silently.
   * If that is your workload, leave this off.
   *
   * Clamped to 5000 ms rather than rejected, so asking for a minute gets you
   * five seconds. Allows and denies are memoized identically (asymmetric
   * caching leaks the outcome through latency), failures are never memoized,
   * and the memo is cleared on any credential change.
   */
  decisionMemoTtlMs?: number;
  /**
   * Install a CONTRACT.md §19 telemetry sink.
   *
   * Receives request start/end, §16 retry and §9 refresh events, so metrics can
   * be wired without this package depending on any metrics library. See
   * `examples/telemetry-hook.ts`.
   *
   * A hook that throws cannot fail the operation that fired it (§19.2 rule 2),
   * and no event payload can carry a token — {@link TelemetryEvent} is a closed
   * union with a fixed field set (§19.2 rule 3). Invoked on the calling path,
   * so it must not block; buffer on your side if you need async delivery.
   */
  telemetryHook?: TelemetryHook;
  /**
   * PEM-encoded client-certificate chain for mutual TLS (§6.1). Presented to
   * the server to authenticate an IoT device / service account. MUST be
   * provided together with {@link AxiamClientOptions.clientKey}. Node only —
   * ignored in the browser (browsers cannot present a client certificate from
   * JS). Presenting a client certificate NEVER relaxes server verification.
   */
  clientCert?: string;
  /**
   * PEM-encoded private key (PKCS#8 or PKCS#1) matching {@link
   * AxiamClientOptions.clientCert} (§6.1). Secret material: it is passed
   * straight to the Node TLS stack and is never retained on a public property,
   * logged, or serialized (§7). MUST be provided together with `clientCert`.
   * Node only — ignored in the browser.
   */
  clientKey?: string;
  /**
   * Expected `iss` claim for locally-verified access tokens (CONTRACT.md
   * §10.1 rule 5). Optional and unset by default — the rule is conditional on
   * configuration, and the SDK never hardcodes an issuer. When set, the §10
   * middleware rejects a token whose `iss` differs.
   */
  expectedIssuer?: string;
  /**
   * Expected `aud` claim for locally-verified access tokens (CONTRACT.md
   * §10.1 rule 6), one value or several; the token's `aud` must contain at
   * least one. A resource server guarding user-facing routes SHOULD set
   * `"axiam:user"`; a machine-to-machine one `"axiam:m2m"`. A client that
   * builds a §10 guard needs it, or `acceptAnyTenantAudience`; other clients
   * need neither.
   */
  expectedAudience?: string | readonly string[];
  /**
   * §10.1 rule 6 opt-out for a §10 guard: admit a token of this tenant issued
   * for any audience. Cannot be combined with `expectedAudience`.
   */
  acceptAnyTenantAudience?: boolean;
  /**
   * §10.1 rule 14, for a UMA resource server: the §10 guard admits a permission
   * token (RPT), which it refuses by default. Does not replace the audience.
   */
  acceptPermissionTokens?: boolean;
  /** Connection timeout in milliseconds. Defaults to DEFAULT_CONNECT_TIMEOUT_MS. */
  connectTimeoutMs?: number;
  /** Request timeout in milliseconds. Defaults to DEFAULT_REQUEST_TIMEOUT_MS. */
  requestTimeoutMs?: number;
  /**
   * Act on another tenant of the caller's organization from construction —
   * CONTRACT.md §5.2 rule 1 (contract 1.51). Every `/api/v1` REST request
   * then also carries `X-Axiam-Tenant: <this value>`, distinct from the
   * `X-Tenant-ID` header {@link tenantSlug}/{@link tenantId} controls, which
   * is unaffected.
   *
   * Meaningful only for an **organization-level** principal; the server
   * answers `403` for an ordinary tenant principal. Construction cannot gate
   * on that — it precedes the login that would reveal it — so only the UUID
   * shape is checked here, client-side, with no wire call; a client already
   * holding a login result should prefer the on-client {@link
   * AxiamClient.actingTenant}, which also gates on `organizationLevel` and
   * `reachableTenantIds`. REST-only: the gRPC interceptor sends no
   * acting-tenant metadata.
   */
  actingTenantId?: string;
}

export const DEFAULT_CONNECT_TIMEOUT_MS = 10_000;
export const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;

/** PEM header that must appear in a certificate chain (§6/§6.1). */
export const CERT_PEM_MARKER = '-----BEGIN CERTIFICATE-----';

/**
 * PEM header for a private key — PKCS#8 (`BEGIN PRIVATE KEY`), PKCS#1
 * (`BEGIN RSA PRIVATE KEY`), or an EC key (`BEGIN EC PRIVATE KEY`) (§6.1).
 */
const PRIVATE_KEY_PEM_RE = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/;

/**
 * A validated mTLS client identity (§6.1). The private key is held behind
 * {@link Sensitive} so it can never leak through a debug/log/serialize path
 * (§7); call `key.expose()` only at the point of handing it to the TLS stack.
 */
export interface ClientIdentity {
  /** PEM certificate chain (not secret). */
  cert: string;
  /** PEM private key, redaction-wrapped (§7). */
  key: Sensitive<string>;
}

/**
 * Validate the §6.1 client-certificate options and, when configured, return
 * the resolved identity. Throws at construction time (consistent with §6's
 * PEM-only rule) when:
 *   - exactly one of clientCert/clientKey is present (they are all-or-nothing);
 *   - clientCert is not a PEM certificate chain;
 *   - clientKey is not a PEM private key.
 *
 * Returns `undefined` when neither is configured. This validation runs on
 * every persona (including the browser, which then ignores the identity) so
 * construction fails fast and identically everywhere.
 */
export function resolveClientIdentity(options: {
  clientCert?: string;
  clientKey?: string;
}): ClientIdentity | undefined {
  const hasCert = options.clientCert !== undefined;
  const hasKey = options.clientKey !== undefined;
  if (hasCert !== hasKey) {
    throw new Error(
      'clientCert and clientKey must be provided together for mutual TLS ' +
        '(one was given without the other) (CONTRACT.md §6.1).',
    );
  }
  if (!hasCert || !hasKey) {
    return undefined;
  }
  if (!options.clientCert!.includes(CERT_PEM_MARKER)) {
    throw new Error(
      'clientCert must be a PEM-encoded certificate chain (expected to contain ' +
        '"-----BEGIN CERTIFICATE-----") (CONTRACT.md §6.1).',
    );
  }
  if (!PRIVATE_KEY_PEM_RE.test(options.clientKey!)) {
    throw new Error(
      'clientKey must be a PEM-encoded private key (expected to contain ' +
        '"-----BEGIN PRIVATE KEY-----" or "-----BEGIN RSA PRIVATE KEY-----") ' +
        '(CONTRACT.md §6.1).',
    );
  }
  return { cert: options.clientCert!, key: new Sensitive(options.clientKey!) };
}
