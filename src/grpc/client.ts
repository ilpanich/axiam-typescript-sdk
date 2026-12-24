// gRPC AuthorizationService client — reused channel, checkAccess/batchCheck
// (D-10/D-13, SC#2 Node half).
//
// The generated ts-proto stubs (`src/gen`, produced by `buf generate` at
// build time — Phase 15 D-01/D-20) are NOT committed and are unavailable in
// this sandbox (no `buf` CLI). Rather than importing from a path that does
// not exist here, this module (a) defines local wire-shape interfaces that
// exactly mirror `proto/axiam/v1/authorization.proto`, and (b) builds the
// gRPC client dynamically via grpc-js's own `makeClientConstructor` (the
// same primitive ts-proto's `outputServices=grpc-js` stubs are built on top
// of) rather than importing a generated class. A buf-enabled build can swap
// `buildAuthorizationServiceClient` below for the real ts-proto-generated
// `AuthorizationServiceClient` from `../gen/...` with NO change to the
// public `AuthzGrpcClient` surface, since both satisfy the same
// `WireAuthorizationServiceClient` shape by construction (same .proto).
// End-to-end wiring against real generated stubs is deferred to a
// buf-enabled CI run (RESEARCH.md D-20; environment note in this plan).

import { readFileSync } from 'node:fs';
import { createSecureContext, type SecureContextOptions } from 'node:tls';
import * as grpc from '@grpc/grpc-js';
import type { AccessDecision, ClientIdentity, Sensitive } from '../core/index.js';
import { AuthError, resolveClientIdentity } from '../core/index.js';
import type { CnfClaim } from '../node/jwks.js';
import type { NodeSession } from '../node/session.js';
import { nodeTlsOptionsOf } from '../rest/session.js';
import { authInterceptor } from './interceptor.js';
import { callWithRefresh } from './callWithRefresh.js';
import { sdkTlsOptions } from '../rest/pqKex.js';
import { IpTargetChannelCredentials, isIpTarget, targetHost } from './ipTargetCredentials.js';

function expose(token: Sensitive<string> | string): string {
  return typeof token === 'string' ? token : token.expose();
}

// Re-exported (not re-declared) so `grpc/index.ts` can still export
// `AccessDecision` from `./client.js` — see `core/authz.ts` for the single
// shared definition (SDK-Q10, C2).
export type { AccessDecision };

// ---------------------------------------------------------------------------
// Wire shapes (proto/axiam/v1/authorization.proto) — mirrored, not imported.
// ---------------------------------------------------------------------------

export interface WireCheckAccessRequest {
  tenant_id: string;
  // `subject_id` is a plain (non-`optional`) proto3 string
  // (`proto/axiam/v1/authorization.proto`), unlike `scope` below. As of
  // contract 1.19 (SDK-Q10) an **empty** value means "the subject carried by
  // the verified token" — proto3 cannot express that as absence, so empty
  // carries the meaning. It stays required on this mirrored wire shape and on
  // the public `CheckAccessRequest` below; see that type for why.
  subject_id: string;
  action: string;
  resource_id: string;
  scope?: string;
}

export interface WireCheckAccessResponse {
  allowed: boolean;
  /**
   * @deprecated SDK-Q10 (contract 1.19) — superseded by {@link reason} (proto
   * field 4), which is what the REST decision body has always called this.
   * Both fields carry the byte-identical string until AXIAM **2.0**, where
   * proto field 2 is removed. Read `reason` instead; see `fromWireResponse`.
   */
  deny_reason: string;
  /** B1 deny-override decision reason (proto field 3). */
  reason_code?: string;
  /**
   * SDK-Q10 (contract 1.19) — the human-readable reason under the name REST
   * already uses. Proto field 4, explicit presence: absent on an allow,
   * present on every refusal. Absent on a *refusal* means a pre-SDK-Q10
   * server, which is exactly when {@link deny_reason} is still consulted.
   */
  reason?: string;
}

export interface WireBatchCheckAccessRequest {
  requests: WireCheckAccessRequest[];
}

export interface WireBatchCheckAccessResponse {
  results: WireCheckAccessResponse[];
}

// ---------------------------------------------------------------------------
// Wire shapes (proto/axiam/v1/userinfo.proto) — mirrored, not imported.
// ---------------------------------------------------------------------------

/**
 * `axiam.v1.GetUserInfoRequest` — an empty message. Identity is derived
 * entirely server-side from the `authorization: Bearer <token>` metadata
 * (CONTRACT.md §1.1), so the request carries no fields.
 */
export type WireGetUserInfoRequest = Record<string, never>;

export interface WireGetUserInfoResponse {
  sub: string;
  tenant_id: string;
  org_id: string;
  // proto3 `optional` fields — absent on the wire unless the access token
  // carried the gating scope ("email" / "profile" respectively).
  email?: string;
  preferred_username?: string;
}

type UnaryCallback<T> = (error: grpc.ServiceError | null, response?: T) => void;

/**
 * The subset of a ts-proto (`outputServices=grpc-js`) generated
 * `AuthorizationServiceClient` this module needs. The real generated client
 * satisfies this shape exactly (unary Node-callback methods), so a
 * buf-enabled build's generated client is a drop-in replacement here.
 */
export interface WireAuthorizationServiceClient {
  checkAccess(
    request: WireCheckAccessRequest,
    metadata: grpc.Metadata,
    callback: UnaryCallback<WireCheckAccessResponse>,
  ): grpc.ClientUnaryCall;
  batchCheckAccess(
    request: WireBatchCheckAccessRequest,
    metadata: grpc.Metadata,
    callback: UnaryCallback<WireBatchCheckAccessResponse>,
  ): grpc.ClientUnaryCall;
  close(): void;
}

/**
 * The subset of a ts-proto (`outputServices=grpc-js`) generated
 * `UserInfoServiceClient` this module needs. As with
 * {@link WireAuthorizationServiceClient}, the real generated client satisfies
 * this shape exactly (single unary Node-callback method), so a buf-enabled
 * build's generated `UserInfoServiceClient` from `../gen/...` is a drop-in
 * replacement.
 */
export interface WireUserInfoServiceClient {
  getUserInfo(
    request: WireGetUserInfoRequest,
    metadata: grpc.Metadata,
    callback: UnaryCallback<WireGetUserInfoResponse>,
  ): grpc.ClientUnaryCall;
  close(): void;
}

/**
 * Public (camelCase, §1) single access-check request shape.
 *
 * `subjectId` is required here, unlike REST's optional `AccessCheck.subjectId`.
 * gRPC calls typically originate from a service-mesh caller with no
 * request-scoped JWT to derive a subject from, so passing it explicitly is the
 * normal case; REST, by contrast, derives the subject from the caller's JWT
 * when `subjectId` is omitted (§5).
 *
 * As of contract 1.19 (SDK-Q10) the *wire* field is optional in the same
 * sense — an empty `subject_id` means "the subject in the verified token" —
 * but this public type has not been relaxed to an optional `subjectId` to
 * match. That is a breaking signature move and is tracked separately from the
 * artifact re-vendor that brought the proto in.
 */
export interface CheckAccessRequest {
  tenantId: string;
  subjectId: string;
  action: string;
  resourceId: string;
  scope?: string;
}

function toWireRequest(req: CheckAccessRequest): WireCheckAccessRequest {
  return {
    tenant_id: req.tenantId,
    subject_id: req.subjectId,
    action: req.action,
    resource_id: req.resourceId,
    scope: req.scope,
  };
}

function fromWireResponse(resp: WireCheckAccessResponse): AccessDecision {
  // SDK-Q10 / CONTRACT.md §11.2 rule 9 (contract 1.19): read `reason`, fall
  // back to the deprecated `deny_reason` only when `reason` is absent on a
  // refusal — that is exactly a pre-SDK-Q10 server, and it is why proto field
  // 4 has explicit presence rather than being a plain `string`. One reason
  // accessor is exposed to callers, never two. `deny_reason` disappears at
  // AXIAM 2.0 and this fallback goes with it.
  const reason = resp.reason !== undefined ? resp.reason : resp.deny_reason;

  return {
    allowed: resp.allowed,
    reason: reason ? reason : undefined,
    // proto3 renders an unset `string` as `""`, so an older server that never
    // set field 3 is indistinguishable from one that set it empty. Both mean
    // "no reason code", and both map to `undefined` rather than to `""`,
    // which would be a value callers could accidentally branch on.
    reasonCode: resp.reason_code ? resp.reason_code : undefined,
  };
}

/**
 * The authenticated caller's OIDC-style identity claims, returned by
 * {@link UserInfoGrpcClient.getUserInfo} (CONTRACT.md §1.1). Public (camelCase,
 * §1) counterpart of the `axiam.v1.GetUserInfoResponse` wire message.
 *
 * `sub`, `tenantId`, and `orgId` are always present. `email` is populated only
 * when the access token carries the `email` scope, and `preferredUsername` only
 * with the `profile` scope — the server gates these exactly as the REST
 * `/oauth2/userinfo` endpoint does.
 */
export interface UserInfo {
  /** Subject (user) UUID. Always present. */
  sub: string;
  /** Tenant UUID. Always present. */
  tenantId: string;
  /** Organization UUID. Always present. */
  orgId: string;
  /** User email — present only with the `email` scope. */
  email?: string;
  /** Preferred username — present only with the `profile` scope. */
  preferredUsername?: string;
}

function fromWireUserInfo(resp: WireGetUserInfoResponse): UserInfo {
  return {
    sub: resp.sub,
    tenantId: resp.tenant_id,
    orgId: resp.org_id,
    // Preserve absence: a missing (scope-gated) claim stays `undefined` rather
    // than becoming an empty string.
    email: resp.email ? resp.email : undefined,
    preferredUsername: resp.preferred_username ? resp.preferred_username : undefined,
  };
}

// ---------------------------------------------------------------------------
// Wire shapes (proto/axiam/v1/token.proto) — mirrored, not imported.
// CONTRACT.md §1.1.1 / §10.3 (contract 1.51).
// ---------------------------------------------------------------------------

/** `axiam.v1.CnfClaim` — mirrors `proto/axiam/v1/token.proto`'s field names exactly. */
export interface WireCnfClaim {
  x5t_s256: string;
  jkt: string;
}

export interface WireValidateTokenRequest {
  access_token: string;
}

export interface WireValidateTokenResponse {
  valid: boolean;
  subject_id: string;
  tenant_id: string;
  org_id: string;
  exp: number;
  /** Present ONLY when the inspected token is sender-constrained (§10.3 rule 3: absence, not an empty message, means unbound). */
  cnf?: WireCnfClaim;
  token_type: string;
}

export interface WireIntrospectTokenRequest {
  access_token: string;
}

/** `axiam.v1.RptPermission` — mirrors `proto/axiam/v1/token.proto`. */
export interface WireRptPermission {
  resource_id: string;
  resource_scopes: string[];
  exp: number;
}

export interface WireIntrospectTokenResponse {
  active: boolean;
  sub: string;
  tenant_id: string;
  org_id: string;
  iss: string;
  iat: number;
  exp: number;
  jti: string;
  scope: string;
  client_id: string;
  token_type: string;
  cnf?: WireCnfClaim;
  permissions: WireRptPermission[];
  ext_exchange_iss: string;
}

/**
 * The subset of a ts-proto (`outputServices=grpc-js`) generated
 * `TokenServiceClient` this module needs. As with {@link
 * WireAuthorizationServiceClient}, the real generated client satisfies this
 * shape exactly, so a buf-enabled build's generated `TokenServiceClient` from
 * `../gen/...` is a drop-in replacement.
 */
export interface WireTokenServiceClient {
  validateToken(
    request: WireValidateTokenRequest,
    metadata: grpc.Metadata,
    callback: UnaryCallback<WireValidateTokenResponse>,
  ): grpc.ClientUnaryCall;
  introspectToken(
    request: WireIntrospectTokenRequest,
    metadata: grpc.Metadata,
    callback: UnaryCallback<WireIntrospectTokenResponse>,
  ): grpc.ClientUnaryCall;
  close(): void;
}

/**
 * Convert a wire `CnfClaim` into the public {@link CnfClaim} shape
 * `node/jwks.ts`'s `verifyTokenBinding`/`verifyCertificateBinding` already
 * consume (CONTRACT.md §10.3: "local verification and gRPC validation share
 * one implementation" — this is the seam that makes it true rather than
 * aspirational).
 *
 * `undefined` in -> `undefined` out: the whole `cnf` message was absent, the
 * unbound case. Present in (even with both members `""`, proto3's rendering
 * of "unset") -> a `CnfClaim` object out, **never dropped** — a present but
 * empty confirmation is §10.3 rule 3's "names neither", which
 * `verifyTokenBinding` must refuse, not silently read as absent. An empty
 * proto3 string reads as absent *within* the object (`""` `x5t_s256` becomes
 * no `'x5t#S256'` key), which is exactly what lets `verifyTokenBinding` see
 * "present, names neither" when both are empty.
 */
function fromWireCnf(wire: WireCnfClaim | undefined): CnfClaim | undefined {
  if (wire === undefined) return undefined;
  const cnf: CnfClaim = {};
  if (wire.x5t_s256) cnf['x5t#S256'] = wire.x5t_s256;
  if (wire.jkt) cnf.jkt = wire.jkt;
  return cnf;
}

/**
 * `validateToken`'s result (CONTRACT.md §1.1.1 rule 3) — every field the
 * `ValidateTokenResponse` message defines, camelCase per §1.
 *
 * `valid: true` means the signature, expiry and tenant check out — it does
 * **not** mean the token is usable by whoever presented it (§10.3 rule 2).
 * When {@link cnf} is present, verify possession against **this caller's
 * own** connection before treating the token as usable — e.g.
 * `verifyTokenBinding({ cnf: result.cnf }, presentedProofs)` from
 * `node/jwks.ts` (or `middleware/index.ts`'s re-export of it), the same
 * function the REST §10 guard applies. `token_type` alone does not tell you
 * whether a token is bound (§10.3 rule 4 / §1.1.1 rule 5): a
 * certificate-bound token is reported `"Bearer"`. Decide boundness from
 * {@link cnf} alone.
 */
export interface TokenValidation {
  /** Whether the signature, expiry and tenant check out. NOT "usable as presented" when `cnf` is set — see the type doc. */
  valid: boolean;
  /** Subject (user) UUID. Empty when `valid` is `false`. */
  subjectId: string;
  /** Tenant UUID. Empty when `valid` is `false` — including for a token from another tenant (§10.3 rule 6: not an error). */
  tenantId: string;
  /** Organization UUID. Empty when `valid` is `false`. */
  orgId: string;
  /** Expiry (Unix seconds). Zero when `valid` is `false`. */
  exp: number;
  /** RFC 7800 confirmation, when the token is sender-constrained. `undefined` means unbound. */
  cnf?: CnfClaim;
  /** `"Bearer"` or `"DPoP"` (RFC 9449 §5) — see the type doc; does not by itself say whether the token is bound. */
  tokenType: string;
}

function fromWireValidation(wire: WireValidateTokenResponse): TokenValidation {
  return {
    valid: wire.valid,
    subjectId: wire.subject_id,
    tenantId: wire.tenant_id,
    orgId: wire.org_id,
    exp: wire.exp,
    cnf: fromWireCnf(wire.cnf),
    tokenType: wire.token_type,
  };
}

/**
 * `introspectToken`'s result (CONTRACT.md §1.1.1 rule 3, RFC 7662 §2.2) —
 * every field `IntrospectTokenResponse` defines, camelCase per §1. See
 * {@link TokenValidation}'s doc for the `cnf`/`tokenType` rules, which apply
 * identically here.
 */
export interface TokenIntrospection {
  /** Whether the token is active (valid and not expired). NOT "usable as presented" when `cnf` is set. */
  active: boolean;
  /** Subject (user) UUID. */
  sub: string;
  /** Tenant UUID. Empty for a token from another tenant (§10.3 rule 6: not an error). */
  tenantId: string;
  /** Organization UUID. */
  orgId: string;
  /** Issuer. */
  iss: string;
  /** Issued-at (Unix seconds). */
  iat: number;
  /** Expiry (Unix seconds). */
  exp: number;
  /** Unique token ID. */
  jti: string;
  /** Space-separated granted scopes (RFC 7662 §2.2). Empty when the token carries no scope claim. */
  scope: string;
  /** The client the token was issued to, when it was issued to one. */
  clientId: string;
  /** `"Bearer"` or `"DPoP"` — does not by itself say whether the token is bound; decide from `cnf`. */
  tokenType: string;
  /** RFC 7800 confirmation, when the token is sender-constrained. `undefined` means unbound. */
  cnf?: CnfClaim;
  /** UMA 2.0 (X2) permissions, present only on an RPT — a record of a decision already made. */
  permissions: Array<{ resourceId: string; resourceScopes: string[]; exp: number }>;
  /** X4 cross-domain provenance: the foreign issuer whose subject token bought this one, when there was one. */
  extExchangeIss: string;
}

function fromWireIntrospection(wire: WireIntrospectTokenResponse): TokenIntrospection {
  return {
    active: wire.active,
    sub: wire.sub,
    tenantId: wire.tenant_id,
    orgId: wire.org_id,
    iss: wire.iss,
    iat: wire.iat,
    exp: wire.exp,
    jti: wire.jti,
    scope: wire.scope,
    clientId: wire.client_id,
    tokenType: wire.token_type,
    cnf: fromWireCnf(wire.cnf),
    permissions: wire.permissions.map((p) => ({
      resourceId: p.resource_id,
      resourceScopes: p.resource_scopes,
      exp: p.exp,
    })),
    extExchangeIss: wire.ext_exchange_iss,
  };
}

function promisifyUnary<TReq, TResp>(
  call: (req: TReq, metadata: grpc.Metadata, callback: UnaryCallback<TResp>) => grpc.ClientUnaryCall,
  request: TReq,
): Promise<TResp> {
  return new Promise((resolve, reject) => {
    call(request, new grpc.Metadata(), (error, response) => {
      if (error) {
        reject(error);
        return;
      }
      resolve(response as TResp);
    });
  });
}

/**
 * Build the gRPC channel credentials for `baseUrl` (§6 — TLS is always
 * strict by default; `customCa` is the ONLY certificate escape hatch, never
 * an insecure/skip-verification surface).
 *
 * A plaintext target (`http://`/`grpc://`) is REFUSED by default (X-2): it
 * would silently drop the channel to `createInsecure()`, sending bearer tokens
 * and tenant metadata in cleartext. Callers who genuinely need a local dev
 * plaintext channel must opt in explicitly with `allowInsecure: true`, which
 * emits a `console.warn`. As a convenience the opt-in is required for ANY host
 * (including loopback) — there is no silent path to an insecure channel.
 *
 * When a §6.1 mTLS client identity is configured it is applied to the secure
 * channel's context (see {@link grpcSecureContextOptions}) — the SAME strict
 * verification as without one, just additionally presenting a client
 * certificate. The identity never affects the plaintext-refusal path.
 */
function buildCredentials(
  baseUrl: string,
  customCa: string | undefined,
  allowInsecure: boolean,
  identity: ClientIdentity | undefined,
  preferStrongestKex?: boolean,
): grpc.ChannelCredentials {
  const isSecure = baseUrl.startsWith('https://') || baseUrl.startsWith('grpcs://');
  if (!isSecure) {
    if (!allowInsecure) {
      throw new Error(
        `AXIAM gRPC refuses to open an insecure (plaintext) channel to "${baseUrl}": ` +
          'bearer tokens and tenant metadata would be sent in cleartext. Use an ' +
          'https:// or grpcs:// target, or pass { allowInsecure: true } to opt in ' +
          'explicitly for a trusted local/dev channel (CONTRACT.md §6).',
      );
    }
    // Explicit opt-in only — never reached without allowInsecure.
    // eslint-disable-next-line no-console
    console.warn(
      `AXIAM gRPC: opening an INSECURE (plaintext) channel to "${baseUrl}" because ` +
        'allowInsecure was set. Bearer tokens and tenant metadata are transmitted in ' +
        'cleartext — never use this outside a trusted local/dev environment.',
    );
    return grpc.ChannelCredentials.createInsecure();
  }
  // §6.2: grpc-js's `createSsl` takes no group list, so the SDK builds the
  // secure context itself — with exactly the inputs `createSsl` would use —
  // and adds the hybrid-first groups. The context is this channel's own.
  const secureContext = createSecureContext(grpcSecureContextOptions(customCa, identity, preferStrongestKex));
  // An IP-literal target must not be sent as the TLS ServerName (RFC 6066 §3;
  // Node 26 refuses it, issue #183), which grpc-js's own credentials always do.
  if (isIpTarget(baseUrl)) return new IpTargetChannelCredentials(secureContext, targetHost(baseUrl));
  return grpc.ChannelCredentials.createFromSecureContext(secureContext);
}

/**
 * The `tls.createSecureContext` options for a secure gRPC channel: what
 * `grpc.ChannelCredentials.createSsl(rootCerts, privateKey, certChain)` builds
 * (`customCa`, else `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, else Node's roots; the
 * §6.1 identity; `GRPC_SSL_CIPHER_SUITES`), plus the §6.3 TLS 1.3 minimum and
 * the §6.2 group list `X25519MLKEM768` first where the runtime has it. Never carries a
 * verification switch: server verification stays strict (§6).
 *
 * @internal exported for tests; the result holds the private key.
 */
export function grpcSecureContextOptions(
  customCa: string | undefined,
  identity: ClientIdentity | undefined,
  preferStrongestKex?: boolean,
): SecureContextOptions {
  const ca = customCa ? Buffer.from(customCa, 'utf8') : defaultGrpcRoots();
  const ciphers = process.env.GRPC_SSL_CIPHER_SUITES;
  return {
    ...(ca !== undefined ? { ca } : {}),
    // mTLS (§6.1): present the client cert+key. Strict server verification is unchanged.
    ...(identity
      ? { key: Buffer.from(identity.key.expose(), 'utf8'), cert: Buffer.from(identity.cert, 'utf8') }
      : {}),
    ...(ciphers ? { ciphers } : {}),
    // §6.3 TLS 1.3 minimum and §6.2 hybrid-first groups, on this channel's own context.
    ...sdkTlsOptions(preferStrongestKex),
  };
}

/** grpc-js's `getDefaultRootsData`: the PEM file `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` names, if any. */
function defaultGrpcRoots(): Buffer | undefined {
  const path = process.env.GRPC_DEFAULT_SSL_ROOTS_FILE_PATH;
  return path ? readFileSync(path) : undefined;
}

function grpcTarget(baseUrl: string): string {
  const url = new URL(baseUrl);
  return url.port ? `${url.hostname}:${url.port}` : url.hostname;
}

const jsonCodec = <T>() => ({
  serialize: (value: T): Buffer => Buffer.from(JSON.stringify(value)),
  deserialize: (bytes: Buffer): T => JSON.parse(bytes.toString('utf8')) as T,
});

/**
 * Construct a real `AuthorizationServiceClient` over grpc-js's own
 * `makeClientConstructor` primitive (the same primitive ts-proto's
 * `outputServices=grpc-js` codegen target uses under the hood). This
 * transport-level client encodes/decodes with JSON as a build-independent
 * stand-in for the protobuf binary codec a buf-enabled build's generated
 * serializers would use — swap this factory for the generated
 * `AuthorizationServiceClient` once `src/gen` exists (D-20).
 */
export function buildAuthorizationServiceClient(
  baseUrl: string,
  credentials: grpc.ChannelCredentials,
  interceptors: grpc.Interceptor[],
): WireAuthorizationServiceClient {
  const checkAccessCodec = jsonCodec<WireCheckAccessRequest>();
  const checkAccessRespCodec = jsonCodec<WireCheckAccessResponse>();
  const batchCodec = jsonCodec<WireBatchCheckAccessRequest>();
  const batchRespCodec = jsonCodec<WireBatchCheckAccessResponse>();

  const ServiceClientConstructor = grpc.makeClientConstructor(
    {
      checkAccess: {
        path: '/axiam.v1.AuthorizationService/CheckAccess',
        requestStream: false,
        responseStream: false,
        requestSerialize: checkAccessCodec.serialize,
        requestDeserialize: checkAccessCodec.deserialize,
        responseSerialize: checkAccessRespCodec.serialize,
        responseDeserialize: checkAccessRespCodec.deserialize,
      },
      batchCheckAccess: {
        path: '/axiam.v1.AuthorizationService/BatchCheckAccess',
        requestStream: false,
        responseStream: false,
        requestSerialize: batchCodec.serialize,
        requestDeserialize: batchCodec.deserialize,
        responseSerialize: batchRespCodec.serialize,
        responseDeserialize: batchRespCodec.deserialize,
      },
    },
    'axiam.v1.AuthorizationService',
  );

  return new ServiceClientConstructor(grpcTarget(baseUrl), credentials, {
    interceptors,
  }) as unknown as WireAuthorizationServiceClient;
}

export type AuthorizationServiceClientFactory = (
  baseUrl: string,
  credentials: grpc.ChannelCredentials,
  interceptors: grpc.Interceptor[],
) => WireAuthorizationServiceClient;

/**
 * Construct a real `UserInfoServiceClient` the same way
 * {@link buildAuthorizationServiceClient} builds the AuthorizationService
 * client — grpc-js's own `makeClientConstructor` primitive (the primitive
 * ts-proto's `outputServices=grpc-js` codegen sits on top of), with a JSON
 * codec as a build-independent stand-in for the protobuf binary serializers a
 * buf-enabled build would generate. Swap this factory for the generated
 * `UserInfoServiceClient` from `../gen/...` once `src/gen` exists (D-20); it
 * satisfies {@link WireUserInfoServiceClient} by construction (same .proto).
 *
 * grpc-js pools subchannels by target + credentials, so a UserInfoService
 * client built against the same `baseUrl`/credentials as the co-located
 * {@link AuthzGrpcClient} shares the underlying connection rather than opening a
 * redundant one (CONTRACT.md §1.1: reuse the existing channel machinery).
 */
export function buildUserInfoServiceClient(
  baseUrl: string,
  credentials: grpc.ChannelCredentials,
  interceptors: grpc.Interceptor[],
): WireUserInfoServiceClient {
  const reqCodec = jsonCodec<WireGetUserInfoRequest>();
  const respCodec = jsonCodec<WireGetUserInfoResponse>();

  const ServiceClientConstructor = grpc.makeClientConstructor(
    {
      getUserInfo: {
        path: '/axiam.v1.UserInfoService/GetUserInfo',
        requestStream: false,
        responseStream: false,
        requestSerialize: reqCodec.serialize,
        requestDeserialize: reqCodec.deserialize,
        responseSerialize: respCodec.serialize,
        responseDeserialize: respCodec.deserialize,
      },
    },
    'axiam.v1.UserInfoService',
  );

  return new ServiceClientConstructor(grpcTarget(baseUrl), credentials, {
    interceptors,
  }) as unknown as WireUserInfoServiceClient;
}

export type UserInfoServiceClientFactory = (
  baseUrl: string,
  credentials: grpc.ChannelCredentials,
  interceptors: grpc.Interceptor[],
) => WireUserInfoServiceClient;

/**
 * Construct a real `TokenServiceClient` the same way {@link
 * buildAuthorizationServiceClient} builds the AuthorizationService client —
 * grpc-js's own `makeClientConstructor` primitive, with a JSON codec as a
 * build-independent stand-in for the protobuf binary serializers a
 * buf-enabled build would generate. Swap this factory for the generated
 * `TokenServiceClient` from `../gen/...` once `src/gen` exists (D-20); it
 * satisfies {@link WireTokenServiceClient} by construction (same .proto).
 *
 * Pools the same way {@link buildUserInfoServiceClient} does: a
 * `TokenGrpcClient` built against the same `baseUrl`/credentials as a
 * co-located `AuthzGrpcClient`/`UserInfoGrpcClient` shares the underlying
 * connection.
 */
export function buildTokenServiceClient(
  baseUrl: string,
  credentials: grpc.ChannelCredentials,
  interceptors: grpc.Interceptor[],
): WireTokenServiceClient {
  const validateReqCodec = jsonCodec<WireValidateTokenRequest>();
  const validateRespCodec = jsonCodec<WireValidateTokenResponse>();
  const introspectReqCodec = jsonCodec<WireIntrospectTokenRequest>();
  const introspectRespCodec = jsonCodec<WireIntrospectTokenResponse>();

  const ServiceClientConstructor = grpc.makeClientConstructor(
    {
      validateToken: {
        path: '/axiam.v1.TokenService/ValidateToken',
        requestStream: false,
        responseStream: false,
        requestSerialize: validateReqCodec.serialize,
        requestDeserialize: validateReqCodec.deserialize,
        responseSerialize: validateRespCodec.serialize,
        responseDeserialize: validateRespCodec.deserialize,
      },
      introspectToken: {
        path: '/axiam.v1.TokenService/IntrospectToken',
        requestStream: false,
        responseStream: false,
        requestSerialize: introspectReqCodec.serialize,
        requestDeserialize: introspectReqCodec.deserialize,
        responseSerialize: introspectRespCodec.serialize,
        responseDeserialize: introspectRespCodec.deserialize,
      },
    },
    'axiam.v1.TokenService',
  );

  return new ServiceClientConstructor(grpcTarget(baseUrl), credentials, {
    interceptors,
  }) as unknown as WireTokenServiceClient;
}

export type TokenServiceClientFactory = (
  baseUrl: string,
  credentials: grpc.ChannelCredentials,
  interceptors: grpc.Interceptor[],
) => WireTokenServiceClient;

/**
 * gRPC transport for `AuthorizationService` (`checkAccess`/`batchCheck`,
 * SC#2 Node half), reusing one long-lived client/channel per instance (D-10
 * — never reconstructed per-call) and injecting auth + tenant metadata via
 * the synchronous interceptor on every RPC.
 */
export class AuthzGrpcClient {
  readonly #session: NodeSession;
  readonly #inner: WireAuthorizationServiceClient;

  constructor(
    session: NodeSession,
    options: {
      baseUrl: string;
      customCa?: string;
      allowInsecure?: boolean;
      /** PEM client-certificate chain for mutual TLS (§6.1); pair with `clientKey`. */
      clientCert?: string;
      /** PEM private key for mutual TLS (§6.1); pair with `clientCert`. Secret (§7). */
      clientKey?: string;
    },
    clientFactory: AuthorizationServiceClientFactory = buildAuthorizationServiceClient,
  ) {
    this.#session = session;
    // Validate + resolve the §6.1 identity (throws on one-of/bad-PEM, §6.1) and
    // apply it to the gRPC channel — the SAME identity the REST transport uses.
    const identity = resolveClientIdentity(options);
    const credentials = buildCredentials(
      options.baseUrl,
      options.customCa,
      options.allowInsecure ?? false,
      identity,
      nodeTlsOptionsOf(session)?.preferStrongestKex,
    );
    this.#inner = clientFactory(options.baseUrl, credentials, [authInterceptor(session)]);
  }

  /** `CheckAccess` over gRPC (SC#2 Node half). UNAUTHENTICATED triggers exactly one shared-guard refresh + one retry (§9.3). */
  async checkAccess(request: CheckAccessRequest): Promise<AccessDecision> {
    const wireRequest = toWireRequest(request);
    const response = await callWithRefresh(this.#session, () =>
      promisifyUnary(this.#inner.checkAccess.bind(this.#inner), wireRequest),
    );
    return fromWireResponse(response);
  }

  /** `BatchCheckAccess` over gRPC — results preserve input order (§1). */
  async batchCheck(requests: CheckAccessRequest[]): Promise<AccessDecision[]> {
    const wireRequest: WireBatchCheckAccessRequest = { requests: requests.map(toWireRequest) };
    const response = await callWithRefresh(this.#session, () =>
      promisifyUnary(this.#inner.batchCheckAccess.bind(this.#inner), wireRequest),
    );
    return response.results.map(fromWireResponse);
  }

  /** Close the underlying gRPC channel. */
  close(): void {
    this.#inner.close();
  }
}

/**
 * gRPC transport for `axiam.v1.UserInfoService` (`getUserInfo`, CONTRACT.md
 * §1.1) — the low-latency counterpart of the server's REST
 * `GET /oauth2/userinfo` endpoint.
 *
 * Reuses the SAME channel/interceptor/refresh machinery as {@link
 * AuthzGrpcClient}: one long-lived client/channel per instance (D-10 — never
 * reconstructed per-call), the shared auth + `x-tenant-id` interceptor
 * (`authInterceptor(session)`), and this session's single-flight refresh guard
 * via `callWithRefresh`. Built from the same {@link NodeSession}, it shares the
 * pooled subchannel with a co-located `AuthzGrpcClient` (no second connection).
 */
export class UserInfoGrpcClient {
  readonly #session: NodeSession;
  readonly #inner: WireUserInfoServiceClient;

  constructor(
    session: NodeSession,
    options: {
      baseUrl: string;
      customCa?: string;
      allowInsecure?: boolean;
      /** PEM client-certificate chain for mutual TLS (§6.1); pair with `clientKey`. */
      clientCert?: string;
      /** PEM private key for mutual TLS (§6.1); pair with `clientCert`. Secret (§7). */
      clientKey?: string;
    },
    clientFactory: UserInfoServiceClientFactory = buildUserInfoServiceClient,
  ) {
    this.#session = session;
    // Validate + resolve the §6.1 identity (throws on one-of/bad-PEM) and apply
    // it to the gRPC channel — the SAME identity the REST/authz transports use.
    const identity = resolveClientIdentity(options);
    const credentials = buildCredentials(
      options.baseUrl,
      options.customCa,
      options.allowInsecure ?? false,
      identity,
      nodeTlsOptionsOf(session)?.preferStrongestKex,
    );
    this.#inner = clientFactory(options.baseUrl, credentials, [authInterceptor(session)]);
  }

  /**
   * `GetUserInfo` over gRPC (CONTRACT.md §1.1). Returns the authenticated
   * caller's identity claims; the request is empty (identity comes from the
   * bearer token in the interceptor-injected metadata).
   *
   * Pre-flight (§1.1.3): with no cached access token this raises `AuthError`
   * client-side, WITHOUT a wire call — the same synchronous cached-token view
   * the auth interceptor reads. A gRPC `UNAUTHENTICATED` response otherwise
   * drives exactly one shared-guard refresh + one retry (§9.3), identical to
   * {@link AuthzGrpcClient.checkAccess}.
   */
  async getUserInfo(): Promise<UserInfo> {
    if (this.#session.tokenManager.cachedAccessToken() === null) {
      throw new AuthError('getUserInfo requires a prior successful login() (no access token present)');
    }
    const response = await callWithRefresh(this.#session, () =>
      promisifyUnary(this.#inner.getUserInfo.bind(this.#inner), {} as WireGetUserInfoRequest),
    );
    return fromWireUserInfo(response);
  }

  /** Close the underlying gRPC channel. */
  close(): void {
    this.#inner.close();
  }
}

/**
 * gRPC transport for `axiam.v1.TokenService` (`validateToken`/
 * `introspectToken`, CONTRACT.md §1.1.1, §10.3, contract 1.51) — the public
 * wrapper §10.3 requires so an SDK validating a token over gRPC has
 * somewhere to read `cnf` from at all: before 1.51 five repositories
 * generated the stubs and in none of them did a public method wrap them.
 *
 * Reuses the SAME channel/interceptor/refresh machinery as {@link
 * AuthzGrpcClient}/{@link UserInfoGrpcClient}: one long-lived client/channel
 * per instance (D-10), the shared auth + `x-tenant-id` interceptor
 * (`authInterceptor(session)`), and this session's single-flight refresh
 * guard via `callWithRefresh`. Built from the same {@link NodeSession}, it
 * shares the pooled subchannel with a co-located client (no second
 * connection).
 */
export class TokenGrpcClient {
  readonly #session: NodeSession;
  readonly #inner: WireTokenServiceClient;

  constructor(
    session: NodeSession,
    options: {
      baseUrl: string;
      customCa?: string;
      allowInsecure?: boolean;
      /** PEM client-certificate chain for mutual TLS (§6.1); pair with `clientKey`. */
      clientCert?: string;
      /** PEM private key for mutual TLS (§6.1); pair with `clientCert`. Secret (§7). */
      clientKey?: string;
    },
    clientFactory: TokenServiceClientFactory = buildTokenServiceClient,
  ) {
    this.#session = session;
    // Validate + resolve the §6.1 identity and apply it to the gRPC channel —
    // the SAME identity the REST/authz/userinfo transports use.
    const identity = resolveClientIdentity(options);
    const credentials = buildCredentials(
      options.baseUrl,
      options.customCa,
      options.allowInsecure ?? false,
      identity,
      nodeTlsOptionsOf(session)?.preferStrongestKex,
    );
    this.#inner = clientFactory(options.baseUrl, credentials, [authInterceptor(session)]);
  }

  /**
   * `ValidateToken` over gRPC (§1.1.1, §10.3). `accessToken` is the token
   * being **inspected** — secret material (`Sensitive<T>`, §7) and a
   * **different** credential from this client's own session token, which
   * authenticates the call itself through the interceptor exactly as
   * `checkAccess`/`getUserInfo` do. There is no default: passing nothing
   * cannot silently fall back to the caller's own token.
   *
   * Precondition (§1.1 rule 3, shared by every gRPC-only operation): with no
   * caller access token this raises `AuthError` client-side, **without a
   * wire call** — the interceptor's `UNAUTHENTICATED` would otherwise send
   * the call to the §9 refresh guard with nothing to refresh.
   *
   * `UNAUTHENTICATED` on the call itself (the CALLER's credential, not the
   * inspected token) triggers exactly one shared-guard refresh + one retry
   * (§9.3), identical to {@link AuthzGrpcClient.checkAccess}.
   */
  async validateToken(accessToken: Sensitive<string> | string): Promise<TokenValidation> {
    if (this.#session.tokenManager.cachedAccessToken() === null) {
      throw new AuthError('validateToken requires a prior successful login() (no caller access token present)');
    }
    const wireRequest: WireValidateTokenRequest = { access_token: expose(accessToken) };
    const response = await callWithRefresh(this.#session, () =>
      promisifyUnary(this.#inner.validateToken.bind(this.#inner), wireRequest),
    );
    return fromWireValidation(response);
  }

  /**
   * `IntrospectToken` over gRPC (§1.1.1, §10.3, RFC 7662). Same caller-token
   * precondition, refresh behaviour and inspected-token/caller-token
   * separation as {@link validateToken}; see its doc.
   */
  async introspectToken(accessToken: Sensitive<string> | string): Promise<TokenIntrospection> {
    if (this.#session.tokenManager.cachedAccessToken() === null) {
      throw new AuthError('introspectToken requires a prior successful login() (no caller access token present)');
    }
    const wireRequest: WireIntrospectTokenRequest = { access_token: expose(accessToken) };
    const response = await callWithRefresh(this.#session, () =>
      promisifyUnary(this.#inner.introspectToken.bind(this.#inner), wireRequest),
    );
    return fromWireIntrospection(response);
  }

  /** Close the underlying gRPC channel. */
  close(): void {
    this.#inner.close();
  }
}
