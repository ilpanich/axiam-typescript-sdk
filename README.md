# axiam-sdk (TypeScript/JavaScript)

[![CI](https://github.com/ilpanich/axiam-typescript-sdk/actions/workflows/sdk-ci-typescript.yml/badge.svg?branch=main)](https://github.com/ilpanich/axiam-typescript-sdk/actions/workflows/sdk-ci-typescript.yml)
[![Coverage Status](https://coveralls.io/repos/github/ilpanich/axiam-typescript-sdk/badge.svg?branch=main)](https://coveralls.io/github/ilpanich/axiam-typescript-sdk?branch=main)
[![npm](https://img.shields.io/npm/v/axiam-sdk)](https://www.npmjs.com/package/axiam-sdk)
[![Docs](https://img.shields.io/badge/docs-TypeDoc-blue.svg)](https://ilpanich.github.io/axiam-typescript-sdk/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Official TypeScript/JavaScript client SDK for [AXIAM](https://github.com/ilpanich/axiam) — Access eXtended Identity and Authorization Management.

**Platform documentation:** <https://ilpanich.github.io/axiam/> — getting started, the authorization model, the OAuth2/OIDC surface, and the operations guides. This README covers the SDK; the site covers the server it talks to.

## Package identity

- **npm package:** `axiam-sdk`
- **Registry:** [npmjs.com/package/axiam-sdk](https://www.npmjs.com/package/axiam-sdk) — stable releases on the `latest` dist-tag, following [semantic versioning](https://semver.org/)
- **Source:** [github.com/ilpanich/axiam-typescript-sdk](https://github.com/ilpanich/axiam-typescript-sdk)
- **License:** Apache-2.0
- **Node:** `>=22` — see [Supported Node versions](#supported-node-versions)

## Contract conformance

This SDK conforms to **contract 1.77** ([what it adds](#contract-177--the-security-round-of-axiam-1100)): CONTRACT.md §1–§13 and §12.7, §14, §15, §17, §19,
§20, §21, §22, §23, §24, §25, §26, §27 (with §27.6.2), §28, §28.12, §29, §30, §31, §32, §33, §36, §37 and §38
(rows 1, 2 and 3), with §32.7 and §33.2 signed (including §6.1 mTLS client certificates, the
§10.1 minimum local-verification set, the §12 OIDC/SSO relying-party helpers, and the §13
`verifyWebhook` signature verifier). Manifest pruning: not offered in any namespace (§27.10). §12 is implemented in full at its 1.38 shape: all
**thirteen** operations, including the four public "Sign in with X" entry points.

### Contract 1.77 — the security round of AXIAM 1.10.0

§34.21's normative clauses that name this SDK are implemented. §27 is 218 operations. What changed:

- `https` only, loopback excepted, and a custom CA adds to the default roots
  ([below](#https-only-and-what-a-custom-ca-does-6-contract-177)).
- `batchCheck` **refuses** more than 100 checks (it does not split them); an `action` or `scope`
  over 256 bytes of UTF-8 is refused. Both are a `ValidationError` before any request.
- Ids of the management surface, and the resource id of a guard, are UUIDs.
- `SecondFactorRequired`, `webauthnStepUpStart` and `SecondFactorProof` for a change of the
  caller's own factors or provider links. An account whose password a directory (LDAP, Active
  Directory) holds sends that password as `currentPassword` for every factor, the first included.
- `ES384` beside `EdDSA`; the revocation feed is polled in the background; reactor events are
  limited and verified over the bytes received.
- `parseMailedLink` reads the token of a mailed link from its fragment. A page of your own must
  read the fragment first, then the query, and remove both from the address bar.
- Do not recognise a person by an `email` whose `emailVerified` is `false` or absent.

### Contract 1.76 — AXIAM 1.9.0

§34.20's normative clauses that name this SDK are implemented. §27 is now 216 operations in 30
namespaces, 13 of them `replace` writes. **The `emailTemplates` namespace and
`privacy.getOidcConsentClient` need AXIAM 1.9.0 or later**; everything else keeps working against
an older server.

- **Email templates.** `client.emailTemplates`: `list`, `get`, `set` and `delete`, each `…Org` and
  `…Tenant`. `set…` replaces all three texts. An unknown `kind` or `source` is kept as sent.
- **No session needed.** `platform.health`, `platform.ready` and `privacy.cancelDelete` work on a
  client that never signed in: someone whose account is marked for deletion cannot sign in.
- **Exports return their content.** `privacy.downloadExport` and `tenants.exportAudit` resolve to
  a `Uint8Array`, the body as received. Both hold personal data. The personal download link works
  once and the call is never retried: store the bytes, and request a new export if the answer was
  lost. The audit trail is held in memory. The client's `requestTimeoutMs` applies to the
  transfer: a large export can need a longer one.

  ```ts
  const exported = await client.privacy.downloadExport(token);
  await writeFile('my-data.json', exported);
  const trail = await client.tenants.exportAudit(tenantId); // NDJSON
  await writeFile('audit.ndjson', trail);
  ```

- **Consent screen.** `privacy.getOidcConsentClient(clientId, redirectUri?)`.
- **Optional members.** `ServiceAccountResponse.tokens_valid_after`,
  `AccountLockReport.address_history` (empty when absent; `console.log` and `util.inspect` show no
  address of a report), `link_deletion_grace_days` on the directory models
  (`setDirectoryConfigFrom` carries it), and `algorithm` on `MfaMethodResponse`,
  `ComplianceReportEntry` and `WebauthnCredential`.
- **Rotating your own secret.** `serviceAccounts.rotateSecret` of the account whose token the
  client holds (adopted client credentials or a device token) drops that token: sign in again.
- **Path parameters** are one percent-encoded segment each; `''`, `'.'` and `'..'` are refused
  with a `NetworkError` before anything is sent.
- **Guards.** The `401` of a refused token from the Express middleware and the Fastify plugin says
  `invalid or expired token` and nothing about why. The reason goes to the optional
  `VerifiableSession.logger`; a failed JWKS fetch is a `console.warn`. Neither carries the token.
  A `503` `authz_unavailable` says `authorization service unavailable` (the transport's error goes to
  the helper's `logger`); a guard that finds itself misconfigured at a request answers `500`
  `internal_error`; the login callback's `401` says an RFC 6749 `error` code or
  `the sign-in failed` (the rest goes to its `logger`). Every `403` of `requireAccess` says
  `access denied`, for a denial and for a server `403` alike; the decision's reason goes to the
  helper's `logger`, control characters escaped.
- **Manifest.** `apply` cannot be cancelled. Still, `close()`, a sign-out or another sign-in while it
  runs ends a role rebind between its two calls: await `apply` first.
- **Organizations.** A deployment operator's `organizations.list` now returns every organization:
  match on id or slug, never take the first item.

### Contract 1.75 — second round of the audit (§34.19, §27.17)

`CONTRACT.md`, `openapi.json` and `management-registry.json` are re-vendored (207 operations in 29
namespaces) and the §27 layer is regenerated. The `CHANGELOG` lists what changed in this SDK. AXIAM 1.8.0 is the first server release that
implements contract 1.75. The SDK also works with an older one, which does not have what is new:

- **Initial access tokens**: `oauth2Clients.revokeRegistrationToken(tokenId)` ends one that has not been
  used (RFC 7591). Repeating it succeeds. `404`: not a token of the tenant, or cleaned up. `409`: already
  used; delete the client that was registered with it, if there is one. `listRegistrationTokens()` gives
  `revoked_at`.
- **The end user's address on a token exchange**: `clientIp`, see
  [Token exchange](#token-exchange-axiam-sdknode-contractmd-15).
- **Federation configurations**: `manages_accounts`, and `allowed_client_ids` and `single_use` in the
  `token_exchange` block. From a server up to AXIAM 1.7.1, which sends none of them, they read as
  `false`, `[]` and `false`. On an update an omitted one keeps its stored value.
- **`AxiamUserInfo.tenantName`**: the display name of the acting tenant. A label to show; never compare it
  or send it as a tenant. `undefined` when the server does not send it.
- **Webhooks**: after a change of `secret` the previous one keeps signing for `secret_grace_secs`
  (default one day); `previous_secret_expires_at` says until when.

### Contract 1.74 — security audit 2026-12-16 remediation (§34.18, §27.16, §38)

Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` (206 operations in 29
namespaces) and regenerated the §27 layer.

| Clause | What it does here |
|---|---|
| (a) own-account step-up (§5.2 rule 4) | `users.update` carries `current_password` as a `Sensitive<string>` (required by the server when you change your **own** email). `users.deleteMfaMethod(userId, methodId, currentPassword?)` and `users.resetMfa(userId, currentPassword?)` take an optional `Sensitive<string>`: given, the body is exactly `{"current_password": …}`; not given, no body and no `Content-Type`. `mfaConfirm(totpCode, currentPassword?)` and `webauthnRegisterFinish(…, currentPassword?)` gain an optional trailing argument, omitted from the body when not given. A request carrying a password or a single-use proof (a TOTP code, a WebAuthn or setup state token, a link `state`, a reset token) is **not replayed by the §9 refresh guard** after its `401` (every wrong attempt counts against the lockout policy): the `401` is an `AuthError` at once — refresh and call again yourself if it was the session. In Node an access token known to be expired is refreshed before such a request is sent. No redirect is followed for any request other than `GET` or `HEAD` (Node; a browser follows redirects itself). Since contract 1.76 Node follows a `GET` or `HEAD` redirect only within its origin or from `http:80` to `https:443` of the same host; any other is a `NetworkError`. |
| (b) account-lock reports | `users.listLockReports(status?, page)` / `listLockReportsAll`, `users.getLockReport(id)`, `users.resolveLockReport(id, { outcome, resolution_note? })`; `AccountLockReport`, `UnlockRequest`, `UnlockResponse`, and the open enums `AccountLockReportStatus`, `UnlockOutcome`. `users.update` (also to `PendingVerification`) and `users.unlock` answer `409` (`ConflictError`) while a report is open. After resolving one, read `account_status` of the answer: an account that was `Inactive` or `Locked` before keeps that status, so do not take `Active` for granted. |
| (c) provider linking (§38) | see "Linking a sign-in provider" below; `users.inviteProviderLink(userId, { federation_config_id })` is generated. |
| (d) role sources | `users.listRoles` answers `UserRoleAssignment[]` — every `RoleAssignment` member plus `source` (open enum `"direct"` \| `"group"`), `group_id?`, `group_name?`. **Source-breaking** for code that named `RoleAssignment[]` as this call's type. |
| (e) legacy OIDC link pair | `federation.oidcAuthorize`: `current_password` (`Sensitive<string>`), `state` optional and ignored, response gains the server's `state`; `federation.oidcCallback` answers `external_account`. Console sign-in only. |
| (f)–(i) | informative; no code change. A sign-in refused for the account's status reads as `401` "invalid credentials" — this SDK never infers an account's status from a sign-in error. |

§38.6 posture:

| SDK | Row 1 (browser link) | Row 3 (native link) | Row 2 (`users.invite_provider_link`) |
|---|---|---|---|
| TypeScript | MUST — implemented | MUST — implemented | MUST — implemented |

#### Linking a sign-in provider (§38)

Five methods on `AxiamClient`, isomorphic (browser, Node, React Native):
`listMyProviderLinks()`, `startProviderLink(federationConfigId, redirectUri, currentPassword,
invitationToken?)`, `completeProviderLink(state, code)`, `unlinkProvider(linkId, currentPassword)`
and `linkProviderIdToken(provider, idToken, nonce, currentPassword)`.

```ts
// Browser: start, send the browser to the provider, complete at the callback route.
const { authorizeUrl, state } = await client.startProviderLink(providerId, `${location.origin}/auth/callback`, password);
sessionStorage.setItem('link-state', state);
location.assign(authorizeUrl);
// … at /auth/callback, on the SAME client configuration (same origin, credentials):
const result = await client.completeProviderLink(params.get('state')!, params.get('code')!);
show(`Linked ${result.link.externalAccount}`); // alreadyLinked: true is a success too
```

- **Console sign-in only** (rule 9). Every one needs the session of a console sign-in (`login`,
  `loginOpaque`, a passkey sign-in, `ssoComplete`, …). A token minted for an OAuth2 client is
  refused `403` — including the token set `loginWithProviderIdToken` (§37) returns — and the SDK
  does not try another credential. A React Native app that signed its user in with §37 **cannot
  link** a second provider this way: sign the person in with `login` (or send them to the AXIAM
  console), then call `linkProviderIdToken`.
- **One cookie jar** (rule 10). `startProviderLink` sets a browser-binding cookie that
  `completeProviderLink` must present. In the browser both requests carry credentials; in Node
  start and complete on the same `createNodeClient` / `createNodeSession` client, whose jar holds
  it.
- **The SDK does not run the browser leg** (rule 11): it opens no URL, follows no redirect and makes
  no PKCE or nonce. `redirectUri` is sent verbatim.
- **Native link.** `nonce` is the **raw** nonce whose SHA-256 hex you gave the provider SDK; pass
  the `{ raw, hashed }` pair `nativeNonce()` (`axiam-sdk/node`) returns, or a raw nonce you made
  with the platform's CSPRNG (React Native). Sign in with Apple is linkable only this way
  (`linkableInBrowser: false`).
- **An account without a password** (contract 1.75, rules 14 and 15). `stepUp` of
  `listMyProviderLinks()` says how the account confirms a change: `password`, `provider` or
  `unavailable`. With `provider`, sign in again at a linked provider whose `canStepUp` is `true` and use
  the token once, within five minutes:

  ```ts
  const { authorizeUrl, state } = await client.startProviderLinkStepUp(linkId, callbackUrl);
  // … send the browser there; at the callback compare `state` first …
  const { stepUpToken } = await client.completeProviderLinkStepUp(state, code);
  await client.startProviderLinkWithProof(providerId, callbackUrl, LinkProof.stepUpToken(stepUpToken));
  ```

  `LinkProof.password(…)` is the other proof; `unlinkProviderWithProof` and
  `linkProviderIdTokenWithProof` take one too. The SDK never chooses a proof or starts a step-up.
  At the callback the provider can return `error` instead of `code`: `another_identity`,
  `sign_in_time_missing`, `sign_in_too_old`, `provider_error` or a code of its own (an open set).
- **`403`** is an `AuthzError` with `error` (`step_up_required`, `step_up_unavailable`), `reasonCode` and
  `serverMessage`. Show the server's message; do not add advice of your own. What helps after
  `step_up_unavailable`, by `reasonCode` (an open set):

  | `reasonCode` | What helps |
  |---|---|
  | `sign_in_too_old` | sign out at the provider, then try again |
  | `sign_in_time_missing`, `provider_cannot_prove_sign_in` | another linked provider, or a password (`firstPassword` of `listMyProviderLinks()` says how to get one) |
  | `managed_by_provider` | only an administrator can change the links |

- **An account managed by its provider** (rule 19): `managed` of `listMyProviderLinks()` is `true`
  (`false` from a server that does not send it). Its links are changed by an administrator only; every
  change by the person is `403` `managed_by_provider`, whatever `stepUp` and `canStepUp` say. The SDK refuses
  nothing by itself, and an application should not either: an administrator's invitation
  (`invitationToken`) still works. Do not offer "forgot password" as a way out.
- **Native link, new code** (rule 16): `startNativeProviderLink(provider)` first. Give `nonceSha256` to
  the provider's SDK, ask for a new sign-in, then
  `linkProviderIdTokenWithProof(provider, idToken, start.nonce, proof, start.state)`.
- **No retry** on any status (rule 12), and `start`, `complete`, `unlink` and the native link are
  not replayed by the §9 guard either; only `listMyProviderLinks` is. Errors: `400` `ValidationError` (a `NetworkError`), `401`
  `AuthError`, `403` `AuthzError`, `404` `NotFoundError`, `409` `ConflictError` (an `AuthzError`:
  linked to another account, or the last way in), `429` `NetworkError`.
- `currentPassword`, `invitationToken`, `idToken`, `nonce`, `code`, the step-up token and an offer accept
  `Sensitive<string>` and are never logged or put in an error.

**An address that already has an account** (contract 1.75, rules 17 and 18). A first provider sign-in
whose address belongs to an account is refused with `409`, which may carry an offer to link the two.
The person signs in to the account once, in the ordinary way, and accepts:

```ts
try {
  await oidc.ssoComplete({ state, code });
} catch (err) {
  if (!(err instanceof AuthzError) || !err.linkOffer) throw err;
  const offer = await client.getProviderLinkOffer(err.linkOffer);
  // Show BOTH names before asking for a password. The offer does not say whether the account has one.
  showProviderAccount(offer.providerName, offer.externalName, offer.externalAccount);
  const login = await client.login(offer.email, password);
  if (login.status === 'mfa_required') await client.verifyMfa(login.mfaToken, totpCode);
  await client.acceptProviderLinkOffer(err.linkOffer); // or declineProviderLinkOffer
}
```

Use one session for all of it: `client` and `oidc` on the same `NodeSession`, or the same browser. An
offer lives fifteen minutes. `logout()` empties the Node jar and with it the cookie the offer needs, so
after `409` `signed_in_to_another_account` sign in as the other person without logging out. A
session from before the offer, or from a provider, needs a `proof` as second argument. SAML and Apple
return to your callback page instead, with `error=account_exists`, `state` and `axiam_link_offer`:
compare `state` before you use the offer.

Tests: `test/rest/federationLinks.test.ts` (the five §38.5 tests, the native variant included),
`test/rest/federationLinkProofs.test.ts` (rules 14-19),
`test/management/contract174.test.ts` (§27.16 (a), (b), (d), (f), lock reports),
`test/rest/stepUp174.test.ts` (`mfaConfirm`, `webauthnRegisterFinish`).

### Contract 1.73 — TLS 1.3 minimum (§6.3, §34.17)

Every TLS connection this SDK opens itself sets **TLS 1.3 as its minimum protocol version**
(`minVersion: 'TLSv1.3'`); TLS 1.2 and older are never offered, and there is no option that lowers
the floor. A server or terminator (load balancer, ingress, AMQP broker) that speaks only TLS 1.2
fails the handshake, surfaced as the transport's usual error (`NetworkError` on REST, `UNAVAILABLE`
on gRPC, a rejected `connect` on AMQP) carrying Node's protocol-version message.

| Transport | Where the floor is set |
|---|---|
| REST, Node (both personas, every client, with or without `customCa` / a client identity) | the `https.Agent` (or jar-aware `HttpsCookieAgent`) the SDK builds per client, or its secure context when `customCa` is set |
| JWKS / discovery, Node | discovery goes through the client's REST agent; every https JWKS fetch and the §10.4 revocation feed go through `node:https` with an SDK-built agent (Node's global `fetch` takes no TLS options) |
| gRPC | the channel's own secure context (`createFromSecureContext`) |
| AMQP | the `tls.connect` options the SDK dials with (`consume`, `connectAuthzRequester`, `reactorServe`) |
| §6.1 mTLS | the same agents, contexts and options as above |
| **REST, browser** | **floor enforced by the platform** (§6.3 rule 4): the browser owns TLS and `fetch`/XHR expose no protocol setting |
| **AMQP channel passed to `createAuthzRequester`** | **floor enforced by the caller**: the caller opened that connection |

Like §6.2 it is per connection: the SDK never changes `tls.DEFAULT_MIN_VERSION` or
`https.globalAgent`. `test/node/tlsFloor.test.ts` starts a local TLS 1.2-only and a TLS 1.3-only
server, trusted through `customCa`, and checks REST (both personas), gRPC, AMQP and the JWKS fetch
are refused by the first and reach the second.

### Contract 1.71 — ECDSA P-384 and P-521 keys (§34.15)

Contract 1.71 adds no operation (202 in 29 namespaces). `KeyAlgorithm` gains `"EcdsaP384"` and
`"EcdsaP521"`.

| Clause | What this SDK does |
|---|---|
| (a) re-vendor; `KeyAlgorithm` gains both values | `openapi.json` and `management-registry.json` re-vendored, `src/management/models.ts` regenerated: `KeyAlgorithm` is `"Rsa4096" \| "Ed25519" \| "EcdsaP384" \| "EcdsaP521" \| (string & {})`. |
| (b) open decoding (§27.13 rule 2) | `KeyAlgorithm` is an open enum exactly as `CertificateType` is: the `(string & {})` arm lets a value this SDK does not list reach the caller as itself, on `CaCertificate`, `GeneratedCaCertificate`, `Certificate`, `GeneratedCertificate` and every list of them; one such value does not fail the response. |
| (c) request builders | `certificates.generate`, `caCertificates.generate` and `caCertificates.generateSigningCa` take any `KeyAlgorithm` and send it as given; nothing is refused client-side. No SDK path re-sends a decoded `key_algorithm` of its own accord (certificates are outside the §27.6 manifest), so an unknown value goes back to the server only if the caller writes it into a request (R-22). |
| (d) P-384 / P-521 client identities (§6.1) | **Implemented, both curves.** Node's TLS is OpenSSL, which loads and signs with PEM PKCS#8 ECDSA P-384 and P-521 keys; REST (both personas) and gRPC hand `clientKey` to it unchanged, and AMQP hands it to the same Node TLS. Nothing process-global is changed. Tests: `test/node/mtls.test.ts` completes a real mutual-TLS handshake with a P-384 and a P-521 client certificate under a CA of the same curve, and the server reads the presented curve; `test/grpc/clientCert.test.ts` builds the gRPC credentials from both (grpc-js creates the OpenSSL context at construction). |
| (e) P-384 / P-521 server chains | **Verified, both curves.** A listener whose certificate is P-384 or P-521 under a P-384 or P-521 CA, trusted through `customCa`, verifies like any other (same tests); without `customCa` the chain is refused. |
| (f) tests | `test/management/contract171.test.ts`: a `Certificate`, a certificate list and a CA list carrying `"EcdsaP384"`, `"EcdsaP521"` and an unknown value decode whole; both new values are sent as given. |

`EcdsaP384` is the value to ask for when a browser will validate a `Server` certificate: browsers
refuse Ed25519 (as a leaf or a CA) and a P-521 TLS leaf. That is a property of the certificate
requested, not of this SDK.

### Contract 1.70 — post-quantum key exchange (§6.2)

Every TLS connection this SDK opens itself offers, in this order, **`X25519MLKEM768`**,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (the last two for a peer limited to the NIST curves),
then X25519, P-256, P-384, P-521, X448, ffdhe2048 and ffdhe3072, and sends a key share for
`X25519MLKEM768` and X25519 only (so an X25519-only server answers without a `HelloRetryRequest`,
and a server that wants another group asks for it). Pure ML-KEM is never offered. This per-connection
list replaces a process-wide one (`--tls-default-ecdh-curve`, `tls.DEFAULT_ECDH_CURVE`, an OpenSSL
configuration file) on the SDK's own connections. A hybrid group is
**offered, never required**: a server that does not pick it gets a classical handshake and nothing
fails. It changes key exchange only — certificates, their signatures, the `CertificateVerify`
signature, AXIAM's EdDSA JWTs and the PKI stay classical; it protects recorded sessions from later
decryption, it does not make authentication post-quantum.

**Floor, per transport.** All three transports run on Node's own TLS, which is OpenSSL, so they
share one floor: **a Node runtime whose OpenSSL is 3.5 or newer** (`node -p process.versions.openssl`).
Official Node builds bundle OpenSSL 3.5 from 22.20.0 and 24.5.0, and every Node 26; a Node linked
against a system OpenSSL (`--shared-openssl`, distribution packages) follows that OpenSSL.

| Transport | TLS stack | Offers `X25519MLKEM768` from | Below that floor |
|---|---|---|---|
| REST (Node; both personas, and the JWKS fetch) | axios → `node:https` → OpenSSL | OpenSSL ≥ 3.5 | no group list is set; Node's default (classical) groups are used, nothing fails, the query reports `false` |
| REST (browser) | the browser's | — | the platform owns TLS; the SDK cannot configure or establish it, so the query reports `false` |
| gRPC | `@grpc/grpc-js` → `node:tls` → OpenSSL | OpenSSL ≥ 3.5 | as REST (Node) |
| AMQP | `amqplib` → `node:tls` → OpenSSL | OpenSSL ≥ 3.5 | as REST (Node) |

**Explicitly configured, per connection.** OpenSSL 3.5's own default group list happens to start
with `X25519MLKEM768` too, but that default is process-wide and anybody's to change
(`tls.DEFAULT_ECDH_CURVE`, an OpenSSL configuration file). So the SDK sets the group list itself on
the objects it builds — the REST `https.Agent` (a Node client with no `customCa` now gets its own
agent instead of `https.globalAgent`), the gRPC channel's secure context (built with exactly the
inputs `grpc.ChannelCredentials.createSsl` uses, then `createFromSecureContext`), and the AMQP
`tls.connect` options — and nothing else. It never changes `tls.DEFAULT_ECDH_CURVE`,
`https.globalAgent`, `OPENSSL_CONF` or any other process-global TLS state (rule 3). Since contract
1.73 the JWKS fetch and the revocation feed also go through an SDK-built `node:https` agent for
an https URL (for the §6.3 floor), so they carry the group list too.

**Prefer the strongest group** (§6.2 rule 8, off by default). `preferStrongestKex: true` on the
client options (REST, the JWKS fetch and gRPC clients built from that client's session), or
`tls: { preferStrongestKex: true }` for `consume`, `connectAuthzRequester` and `reactorServe`, puts
`SecP384r1MLKEM1024` first. It cannot fail a handshake that would succeed without it, and other
clients are unaffected. It costs a larger first flight, or one more round trip. It is not a FIPS
mode or a compliance claim.

```typescript
const client = createNodeClient({ baseUrl, tenantId, preferStrongestKex: true });
```

**Capability query.** `postQuantumKexAvailable()` (root entry) returns `{ rest, grpc, amqp }`:
whether the connections the SDK opens on each transport will offer the group in this runtime, as
configured. It is derived, not hard-coded: a local `tls.createSecureContext` probe with the group
list (OpenSSL < 3.5 refuses it), plus Node's TLS 1.3 ceiling (`tls.DEFAULT_MAX_VERSION`, which an
application can lower). No network I/O. In a browser all three are `false`.
`client.postQuantumKexAvailable()` answers for one `AxiamClient`: its `rest` is `true` only if the
client's HTTPS agent is one the SDK built. **A caller-supplied client is reported honestly**: an
`AxiamClient` adopted over a `SharedSession` the caller built around their own axios instance or
agent is never modified and reports `rest: false`. An AMQP channel the caller opened and passed to
`createAuthzRequester` is the caller's connection: the SDK does not configure it, and `amqp`
describes only the connections the SDK dials itself (`connectAuthzRequester`, `consume`,
`reactorServe`).

**Negotiated group (rule 5).** `client.negotiatedKeyExchangeGroup()` returns the `NamedGroup` name
(`"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`, …) of the most recent REST connection, as far as
Node reports it. Node 26 names every group. Node 22 names the classical ones only, and three hybrids
are offered, so a hybrid connection reads `"unknown"` there. `undefined` means no connection yet.
**gRPC and AMQP do not expose it:** grpc-js gives no access to the channel's TLS socket, and the
AMQP connections the SDK opens are private to the requester/consumer it returns.

**Tests.** `test/node/pqKex.test.ts` runs the three §6.2 tests on all three transports against
local TLS 1.3 servers (Node's own, or — where Node's OpenSSL cannot serve the hybrid group — a Go
≥ 1.24 helper, `test/node/testdata/pq-tls-server.go`) trusting a run-time-generated CA through
`customCa`: hybrid-only (succeeds where the query says `true`, fails
where it says `false`), X25519-only (succeeds, reads `x25519`), and Node's process-wide TLS
defaults and `https.globalAgent` unchanged afterwards. `test/node/pqKexOrder.test.ts` reads the
group order off each transport's `ClientHello`. `test/rest/pqKex.test.ts` covers the probe's
fallback, the group naming, and the caller-built session.

### Contract 1.68 — security audit 2026-11-14, Wave 2 (§34.12) — release 1.4.0

Release 1.4.0 is a **minor** release with three **behaviour changes for integrators** — the login
glue binding (C7), the `returnTo` rule (C6) and `requireRole` reading only the `roles` claim (N15).
Read the migration notes in the [CHANGELOG](./CHANGELOG.md#140---unreleased) before upgrading.

| Clause | What this SDK does |
|---|---|
| (a) login glue binds the callback to the browser (C7, §12.8 rules 1, 2, 4) | `oidcLoginHandlers` (Express) and `oidcLoginPlugin` (Fastify) set `__Host-axiam_oidc_bind` at login (`axiam_oidc_bind` without `Secure` only for a plain-HTTP loopback `redirectUri`), store its SHA-256 as `OidcStateEntry.bindingDigest`, and at the callback consume the state **first**, then compare in constant time; a missing or different cookie is the uniform `401` with no code exchange and no `onSuccess`. Every callback response clears the cookie, including the error response the framework sends when the state store or `onSuccess` throws (the error itself still reaches the application's error handler). `onSuccess` receives the framework request as a third argument. The framework-neutral `completeOidcLogin` takes the presented cookie in a new `context` argument and refuses every callback without one. Design: [`docs/login-glue-binding.md`](./docs/login-glue-binding.md). |
| (b) `returnTo` (C6, §12.8 rules 3, 4) | Followed only as a same-origin relative path (`isSafeReturnTo`), checked when stored and again before the redirect; otherwise dropped. `allowReturnTo` widens it. |
| (c) unknown-`kid` re-fetch window (§12.4 rule 2) | One 60 s window for every refresh, implemented by the verifier's own key-set cache (contract 1.69: TTL at most 300 s, bounded stale-if-error, see `test/node/jwksStaleIfError.test.ts`). The rule's conformance test is carried (`test/node/jwksRefetchWindow.test.ts`) against the §10 verifier: with a warm cache, 50 tokens with 50 different unknown `kid`s in one window cost at most one JWKS fetch and are all rejected; with the mocked clock past the window and a rotated set, the new `kid` is accepted after one fetch. The §10 verifier is bound to the JWKS URI and reads no discovery document. |
| (d) access-token kind (N14, §10.1 rules 10–12) | `verifyAccessToken` and `authenticateRequest` refuse a header `typ` other than `at+jwt` (case-insensitive, `application/` allowed), a `purpose` claim, and a header with no `kid` (no single-key fallback). A token from a server before 1.67 (`typ: JWT`) is refused. |
| (e) roles (N15, §11.2 rule 11) | `AxiamIdentity.roles` is the token's `roles` claim only (`undefined` when absent, `[]` kept distinct); the new `AxiamIdentity.scopes` carries `scope`. `requireRole`/`requireRoleHook`/`@RequireRole` fail closed without a `roles` claim; `requireScope`/`requireScopeHook`/`@RequireScope` are added. **Request the `roles` scope** (and register it on the client) for `requireRole` to admit anyone. |
| (f) signed `AuthzResponse` (N2, §8) | New `AuthzRequester` (`createAuthzRequester(channel, …)` / `connectAuthzRequester(amqpsUrl, …)`): publishes a signed `AuthzRequest` with fresh random `correlation_id` and `nonce` to `axiam.authz.request` on the default exchange, `reply_to` a private exclusive auto-delete broker-named queue (an empty or `axiam.`-prefixed name is refused), and resolves `check()` only with an answer `AuthzResponseVerifier` verifies over its received bytes (tenant subkey, own `tenant_id`, the request's `correlation_id` and `nonce`). Forged or mismatched answers are nacked without requeue and the check keeps waiting, until its timeout. An unsigned answer is discarded (`unsigned`) and the check keeps waiting; there is no option to accept one (contract 1.69, #881). Every discard logs one warning with `timestamp`, `exchange`, `routingKey`, the requester's own `tenantId` and a `reason` (`malformed`, `unsigned`, `signature`, `tenant`, `unknown_request`), never a signature or a nonce (contract 1.69, #883). `connectAuthzRequester` handles its own connection's and channel's `'error'` (logged, never an uncaught exception) and `'close'` (the requester closes, releasing every waiter at once); with `createAuthzRequester` the caller owns both. The four contract vectors and the request vector are tests. |
| (g) §3a for every cookie-accepting guard | No change: `axiamMiddleware` and `axiamPlugin` already apply it, and every §11 helper reads their identity. |
| (h), (i) | Informative; no SDK change. |

### Contract 1.66 — sign-in hardening (§34.10)

Contract 1.66 adds no operation and changes no API here. A federated sign-in is bound to the client
that started it (§12.1 rule 12b): `ssoStart`, `ssoStartOauth2` and `samlLogin` set an
`__Host-axiam_fed_bind` cookie, and the completions refuse with `401` without it. The §4 jar carries
it, so **send the start and the completion of one sign-in through the same client instance** — a
backend that builds a fresh client per HTTP request, or completes on another replica's client, is
refused, and that `401` is terminal for the sign-in. The optional `reauthenticate` start input (rule
12c) is not exposed.

### Contract 1.65 — the 1.2.0 release (§34.9)

Contract 1.65 adds no management operation (202 in 29 namespaces). It adds native sign-in with a
provider ID token (§37) and the `idpHint` input of `oidcBegin` and `oidcPar` (§12.1, §26.2 rule 8).
See [Native sign-in](#native-sign-in-with-a-provider-id-token-contract-165-37) and
[Choosing the provider](#choosing-the-provider-idphint-contract-165).

| Item | What this SDK does |
|---|---|
| (a) §37 native sign-in | `OidcClient.loginWithProviderIdToken(provider, idToken, nonce, options?)` and the SHOULD helper `nativeNonce()` returning `ProviderNonce`, with all thirteen §37.9 tests. |
| (b) `idp_hint` | `idpHint` on `oidcBegin` (emitted once as `axiam_idp_hint`) and on `oidcPar` (pushed body only). |
| (h) server floor (D-N33) | Federation-config admin calls need an AXIAM server **1.2.0 or later**: `FederationConfigResponse.native_login` is required from 1.2.0, and (no runtime response validation here) a response from an older server decodes with `native_login` `undefined`. |
| (c) a replayed refresh token ends the session | No code change. `oidcRefresh` is single-flight (§9), so a burst is one wire call; `invalid_grant` is an `OAuthProtocolError`, never retried. Confirmed by a test. |
| (d), (e), (f), (g) | No code change. The SDK parses no handoff callback URL; `ssoCompleteHandoff` takes the `code` the caller already extracted. |
| (g), (i), (j) regenerated members | The §27 layer is regenerated: `default_idp`, `refresh_reuse_response` (preserved by the read-modify-write `update` forms), `native_login`. |

### Contract 1.64 — the 1.1.2 release (§34.8)

Contract 1.64 adds no operation (202 in 29 namespaces). Every item of §34.8 that asks anything of
this SDK, and what it does:

| Item | Rule | What this SDK does |
|---|---|---|
| (b) a `429 rate_limit_exceeded` on a poll is waited out | §14.2 rule 9, §14.6 | `devicePoll` raises any `429` as an `OAuthProtocolError` with `error == "rate_limit_exceeded"` (the status decides, not the body: a bodiless `429`, or one saying `slow_down`, included; never `slow_down`). `deviceLogin` treats it as non-terminal: it waits `Retry-After` as a minimum (delta-seconds form), counts the wait as one interval, does **not** raise the interval (only the `400` does), and polls again. A wait that would pass the `expires_in` deadline, measured on the clock from the authorization, ends in `expired_token` and sends nothing after it. A `5xx` mid-poll is a transport failure whatever its body (`500 {"error":"server_error"}` included): retried under §16 inside the poll (three requests in all, a transport failure likewise; never a `429`), then the loop takes its next interval. A §16 retry inside the poll never passes the deadline either: a wait that would reach it (a `Retry-After` included) is not served and the typed `expired_token` is raised (the CIBA loop is bounded the same way, §34.2 P10). |
| (c) the refusal at `plan` names the member, and the value where the SDK keeps it | §27.6.2 item 4 | Already held: `plan` names the member and the value (this SDK keeps the text). |
| (a), (d)–(j) | | Informative or no SDK work. |

Follow-ups of the contract 1.63 conformance review (#148): in the browser persona an `/oauth2/*`
request uses the fetch adapter with `credentials: 'omit'`, so a same-origin `axiam_*` cookie is not
sent either (§12.1 rule 3, C163-12), and so does an RFC 7592 registration call (C164-06); the Node
persona keeps its jar-free agent pair.

### Contract 1.63 — the 1.1.1 release (§34.7)

| Item | Rule | What this SDK does |
|---|---|---|
| (a) no session cookie, no CSRF header on `/oauth2/*` | §6.1 rule 11, §12.1 rule 3, §14.6 | Every `/oauth2/*` request goes through the jar-free agent pair and carries no `X-CSRF-Token`, whether or not a device credential is adopted (a path-prefix match: the federation `oauth2/start`/`callback` routes are session endpoints and are unaffected). |
| C162-07 (§34.6 (ab)): an unknown open-enum value on an unstated manifest member | §27.6.2 item 4 | `plan` raises a `ValidationError` naming the member and the value, before any write; stating the member resolves it. |
| C162-08 (§34.6 (ac)): `termination_action` has no "none" in a manifest | §27.6.2 item 4 | A stated `terminationAction: null` is refused at `plan` with zero wire calls. |
| (c) the AMQP producer's local refusal | §8 (MAY) | Not applicable: this SDK ships no helper that builds or signs an `AuditEventMessage`. |

### Contract 1.62 — the 1.1.0 release (§34.6)

Contract 1.62 accompanies the 1.1.0 platform release; this SDK's release of it is **1.1.0**
(release 1.0.1 was never tagged, so contract 1.61 below ships in the same release). Every item of
§34.6 that names TypeScript, and what this SDK does:

| Item | Rule | What this SDK does |
|---|---|---|
| (l) the `network` namespace | §36 | `client.network`: twelve operations (202 in 29 namespaces in all) — `listSegments`/`listSegmentsAll`, `createSegment`, `getSegment`, `replaceSegment`, `deleteSegment(id, version)`, `listProfiles`/`listProfilesAll`, `createProfile`, `getProfile`, `replaceProfile`, `deleteProfile(segmentId, version)`, `getPolicy`, `replacePolicy`. Every write carries the version you read, exactly as given, and is never retried; a `409` is a `ConflictError` whose `reasonCode` is the body's `reason_code`; a `403` is an `AuthzError` carrying `action` and `resourceId`. The decision route `POST /network/decide` is not SDK work and has no method. |
| (n), (u), (v), (w) `network` in a manifest | §27.6.2 | `ManagementManifest.network` — `policy`, `segments[]` (key: site + kind + name, `kind` the wire spelling `access`/`quarantine`), `profiles[]` (key: its segment). Ordered policy, segments, profiles; drift judged on the read (a clamped timeout, `filterIds` as a set); duplicate natural keys and a repeated Filter-Id refused at `plan` with zero wire calls; `Update`s are version-conditional full replacements; a `409` stops the apply and `failure(report).reasonCode` names it. **No pruning**: like every namespace here, `network` is never deleted from. |
| (e) the change-taking form | §32.2 | `ssfStreamInputWith(stream, changes)` sends `events_requested` and `expected_updated_at` as read and cuts `events_requested` to a lowered `events_allowed`. `ssfStreamInputFrom` stays, and its documentation names the caller's duty. |
| (f) an assigned `null` is "none" | §27.11 rule 5, §32.2 | `user_id` on `certificates.generate`/`signCsr` and `expected_updated_at` on `ssf` and `scimTargets` writes: a `null` is dropped from the body, never sent. |
| (g) `expected_updated_at` is the server's string | §32.2 | Already held: `SsfStream.updated_at` is the response's own string and both converters send it unchanged. |
| (h) the three meanings at the call site | §32.2 | The TSDoc of `ssf.updateStream` states them. |
| (i) the request `user_id` is an untyped string | §27.11 rule 5 | Already held: `user_id?: string \| null` on both requests; the response `Certificate.user_id` stays as it was. |
| (m), (t) the device grant authenticates its client | §14.1 rule 2 | `deviceAuthorize` and each `devicePoll` send a configured `clientSecret` as `client_secret` in the form body (never `Authorization: Basic`) and an mTLS client presents its certificate; a public client sends none and is not refused; the poll sends `client_id`; a `401 invalid_client` is an `OAuthProtocolError`, made once, outside the §9 refresh guard. `private_key_jwt` client authentication and DPoP proof generation are not implemented by this SDK. |
| (a)–(d), (k), (p)–(s) | | Informative or no SDK work: nothing to do (`CibaPendingList` stays unmodelled). |

**SemVer.** A contract record may add a member or widen a type in a **minor** release; a removal
waits for **2.0.0**. 1.1.0 is a minor release: the one source-level break it records (the manifest
`Target` union gains three members) is of the additive kind, and it is named in the CHANGELOG.

### Contract 1.61 — the 1.0.1 fields (§34.5), released in 1.1.0

Contract 1.61 is additive and clarifying: no route, no operation, one new optional member on
each of three models, and rules about what a read-modify-write sends. What changed here:

| Row | Rule | What this SDK does |
|---|---|---|
| `Certificate.user_id` | §27.11 rule 5 | `user_id?: string \| null` on `Certificate` and `GeneratedCertificate`: a UUID, `null` and an absent member all decode, the last two meaning "no account named"; never coalesced to a nil UUID or taken from `metadata`. On `CreateCertificateRequest` and `SignCertificateCsrRequest` it is sent exactly as given when you set it and the key is absent when you do not; the SDK does not judge the value (the server answers `400`). |
| `SsfStreamInput.expected_updated_at` | §32.2, §32.3 rule 4 | Optional; sent exactly as the stream's `updated_at` was read (not re-formatted) and absent when unset. `ssfStreamInputFrom` fills it with the read's `updated_at`, so a stream written since (the receiver's pause or narrowing included) answers `409` (`ConflictError`, never retried). |
| `events_requested` on update | §32.2 | Absent resets the stream to every allowed event, `[]` is stored as the receiver's "none", a list is stored as given. `ssfStreamInputFrom` always sends the list it read, `[]` as `[]`; if you lower `events_allowed` yourself, cut `events_requested` to it. |
| `CibaPendingList.total_pending`, `truncated` | §33.3 rule 16 | Not modelled: the type belongs to the console's `GET /api/v1/ciba/requests` route, which no registry operation returns and no SDK drives. |

### Contract 1.60 — the answers to #588 and the release wave (§34.4)

Contract 1.60 changes no route; it answers the questions the 1.59 ports raised (§34.4
A1 – B9, C-1 – C-16) and adds the 1.0.0 release wave's members. Every §34.4 row assigned to
TypeScript:

| Row | Rule | What this SDK does |
|---|---|---|
| A3 | §32.7 step 4, P6 | A failed cold-cache fill and a failed expiry refresh of the SSF key cache count toward the once-a-minute limit; the cache expires after ten minutes (`JWKS_CACHE_MAX_AGE_MS`). |
| B1, C-1 | §32.7 step 9, P3, P4 | A replay store that cannot answer (a throw, a rejection, any answer but `true`/`false`) gives no verdict: `verifySet` raises `NetworkError`, the store's failure on `cause`, and `poll` leaves the SET unjudged. A `SetRefusedError` thrown from inside a store is wrapped too, so no store failure carries a reason code. |
| C-3, C-4 | P1, §19.1 | After the replay store fails in a `poll` batch it is not asked again: every later SET that verifies is unjudged, one that fails verification is still refused. A `poll` that returns with SETs unjudged emits the §19 `ssfUnjudged` event (count and category, `key_fetch` or `replay_store`; no `jti`). |
| §15.2 rule 9 | §15 | The `actor_token` is the same client's `client_credentials` token. |
| §8 minimal profile | §8 | A broker confirm is not evidence that AXIAM saw a message. |
| §31 `expected_updated_at` | §31.3 rule 4 | On `ScimTargetInput`, sent exactly as given and only when set; `scimTargetInputFrom` carries the read's `updated_at`, so a read-modify-write of a target written since is `409`. |
| §27.15 `window_minutes` | §27.15 note 1 | On the `notificationRules` models, sent as given (never clamped) and only when set. |
| §27.15 `allow_sha1_signatures`, `idp_metadata_signing_cert_pem` | notes 6, 7 | On the three federation configuration models, sent only when set; a response without `allow_sha1_signatures` (a server before 1.0.0) reads `false`. |
| §27.15 note 8 | §27.4 rule 5 | `federation.updateConfig`: each of the ten nullable members of `UpdateFederationConfigRequest` is cleared by `null` and left unchanged when `undefined`, and the body carries exactly the members you set. Setting or clearing `apple_team_id` and `apple_key_id` needs `client_secret` in the same request (`400` otherwise). |
| §12.1 refresh `scope` | §12.1 | An `oidcRefresh` result's `scope` is the refresh response's, which may be narrower than the grant's. |
| §21.5 discovery | §21.5, §12.1 | `OidcConfiguration` carries the four revocation and introspection auth members, all optional; a document without them decodes. |

### Contract 1.59 — the Phase 23 ports review (§34)

Contract 1.59 changes no wire shape; it clarifies §28.12 and §29 – §33 (§34.2 P1 – P12) and
lists what the review of this SDK found (follow-up F-59-02). What changed here:

| Row | Rule | What changed |
|---|---|---|
| R-18 | §30.5, §31.5, §32.5, §7 rule 1 | A management write that fails with a `5xx` or a transport error no longer carries its request — and so its `bind_secret`, `credential`, `authorization_header`, or §27.5 secret — in `NetworkError.cause`: the cause is rebuilt from an allow-list of diagnostics. |
| R-1 | §32.7, P1 | `SsfReceiver.poll` returns the SETs it judged and leaves one it could not judge unrecorded, listed in `unjudged`; it never keeps a `jti` it does not return. |
| R-7 | §32.7, P7 | The SSF section says `poll` is retried on `408` and `429`, as it always was. |
| R-20 | §29.5, §31.2, P12.1 | Every `directory`, `saml`, `scimTargets` and `ssf` response keeps only the members its type declares, at every depth; an unknown union arm keeps only its `type`. |
| R-23 | §28.12.2 rule 4, P12.4 | `updateClientRegistration` sends no list the read lacked, and a list of an unexpected shape as read; `redirect_uris`, `grant_types` and `response_types` are optional on `ClientRegistration`. |
| R-28 | §27.4 rule 5, §29.2, §21.3.1 | Generated docs no longer call every replacement body all-required or every all-optional type sparse; seven mTLS aliases, not six. |
| §33.8 t8 | §33.7 rule 5, P8 | `cibaPoll` retries a `5xx` whatever its body, `500 {"error":"server_error"}` included. |

The choice P1 leaves open: `poll` takes the second form — return what was judged, leave the
unjudged unrecorded and list their `jti`s — and, when it accepted nothing, records nothing and
throws the failure (the first form's outcome).

### Contracts 1.53 – 1.58

| Section | What ships | Where |
|---|---|---|
| §28.12 RFC 7592 client configuration (1.53) | `readClientRegistration`, `updateClientRegistration`, `deleteClientRegistration`, `ClientRegistration` | `AxiamClient` (see [below](#rfc-7592-client-configuration-contract-153-2812)) |
| §30 directory configuration (1.54) | the `directory` namespace, explicit-`null` sparse update, `setDirectoryConfigFrom` | `client.directory` |
| §29 SAML service-provider registration (1.55) | the `saml` namespace, `parseSpMetadataFromUrl` / `FromXml`, `samlServiceProviderInputFrom` | `client.saml` |
| §32 SSF stream registration (1.56) | the `ssf` namespace, `ssfStreamInputFrom`, `ssfStreamInputWith` (1.62) | `client.ssf` |
| §32.7 SSF receiver helper (1.56) | `SsfReceiver.verifySet` / `.poll` | `axiam-sdk/node` |
| §31 outbound SCIM targets (1.57) | the `scim_targets` namespace, `scimTargetInputFrom` | `client.scimTargets` |
| §33 CIBA, and §33.2's signed form (1.58) | `cibaInitiate`, `cibaPoll`, `cibaAwait`, `cibaHandlePing`, `CibaRequestSigner` (PS256, ES256, EdDSA) | `OidcClient` (`axiam-sdk/node`) |
| §21.3.1 vector A amended (1.58) | `mtls_endpoint_aliases.backchannel_authentication_endpoint`, the seventh alias | `OidcConfiguration` |

**Not shipped, and why:** nothing in these sections is declined. Two placement notes:
`SsfReceiver` is Node-only (it verifies Ed25519 signatures with `node:crypto`), and the CIBA
helpers live on the Node-only `OidcClient` with the rest of §12, as §33.6 asks ("the handle
that already carries `oidc_exchange` and `device_authorize`"). A CIBA client authenticates
by `clientSecret` (`client_secret_post`) or by the session's §6.1 client certificate
(`tls_client_auth`); this SDK has no `private_key_jwt` client authentication (§21.8 is
informative), so a CIBA client registered for `private_key_jwt` cannot use these helpers.

### Contract 1.51 — the dogfooding remediation

| Item | Status |
|---|---|
| §5.2 rule 1 — the acting tenant, `X-Axiam-Tenant` (`AxiamClientOptions.actingTenantId`, `client.actingTenant()`/`.clearActingTenant()`) | Shipped |
| §6.1 rules 6–10 — `authenticateDevice()`, the mTLS device login | Shipped |
| §1.1.1 / §10.3 — `TokenGrpcClient.validateToken`/`.introspectToken` | Shipped |
| §10.1 rule 9 at the default middleware entry point | **Fixed a real defect** — see the §10.1 section below and the CHANGELOG's `[Unreleased]` Breaking entry |
| §10.1 rule 9 at `Verifier.verifyAccessToken` itself | **Fixed a real defect** — see the §10.1 section below and the CHANGELOG's `[Unreleased]` Breaking entry |
| §27.6.1 — manifest `resources[].metadata`, the two-shape role binding, `serviceAccounts` | Shipped |
| §27.6.1 — manifest `webhooks` | **Declined** — named by the contract without being specified, and no consumer has asked for it |
| §6.1 rule 7 as a typestate | **Declined** — the client-side `AuthError` the rule itself names as conforming is what this SDK ships; a typestate would make `AxiamClient` generic in every caller for the sake of one operation |

See each linked section below for the full behaviour, and CHANGELOG.md's `[Unreleased]`
section for the complete Added/Changed/Fixed/Breaking list.

**§12's operations live on `OidcClient`, not on `AxiamClient`** — the separate host §12.2
permits where a packaging constraint requires one, which here is CI's proof that a `/rest`
browser bundle pulls in no Node-only code. §12.2 forbids splitting them across two hosts, so
the four operations contract 1.38 adds are on `OidcClient` too, with the nine that preceded
them, even though three of them need no Node-only code at all.

§27 is implemented **in full**, both halves: the 218-operation imperative surface *and*
the §27.6 declarative manifest with its §27.7 `defineManifest` and decorator forms. The
contract asks an SDK that ships only one half to say which; this one ships both.

§28 (MCP resource-server helpers) is implemented on **both** framework surfaces — the
Express middleware and the Fastify plugin — with all three operations, the
`resourceMetadataUrl` guard option and §28.9's five required tests. This SDK is §28.10's
reference implementation: it lands first and the ten ports are read against it.

§12.7, §14, §15, §17, §19, §20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30,
§31, §32, §32.7, §33 and §33.2 signed are named rather than folded into the range because they landed after this SDK already claimed §1–§13:
widening the range silently would turn a statement that was true when written into a
different claim without anyone editing it.

### §10.1 minimum local-verification set

`axiamMiddleware` / `axiamPlugin` (and the `requireAuth` / `requireAccess` / `requireRole`
helpers built on them) funnel through `authenticateRequest`, which applies **every** §10.1
rule on every inbound token: `alg` (EdDSA or ES384) pinned before the JWKS is consulted, a REQUIRED
`exp` (`jose` only checks `exp` *if present*, so `requiredClaims: ['exp']` is passed
explicitly), `nbf` honoured when present, `tenant_id` asserted against the session's
configured tenant, `iss` checked when configured, `aud` against the guard's audience (below), a permission token refused (below), all under a named 60-second
`CLOCK_SKEW_LEEWAY_SEC`, **since contract 1.68 rules 10–12** (a header `typ` other than `at+jwt`,
a `purpose` claim, or a header with no `kid` is refused, so AXIAM's MFA-challenge and WebAuthn
state tokens never pass as access tokens) — **and, since contract 1.51, rule 9**: a token carrying `cnf` is
refused unless transport evidence backs it. `axiamMiddleware`/`axiamPlugin` derive that
evidence automatically from the request's own raw socket (the peer certificate the TLS
layer verified for *this* connection, when Node itself terminates TLS) via the new
`certificateProofFromSocket`; a deployment behind a proxy that forwards nothing still
refuses a bound token, correctly, rather than silently accepting it. **This closes a real
defect**: before 1.51 `authenticateRequest` applied no rule-9 check at all, so a `cnf`-bound
device token (every token `authenticateDevice()`, §6.1, mints) passed through as an
ordinary bearer credential. See the CHANGELOG's `[Unreleased]` Breaking entry.

**A second, independent defect in the same rule closed alongside it:**
`Verifier.verifyAccessToken` — the SDK's own documented "anything guarding a
route MUST use this" entry point (see `verifySignatureOnlyUnchecked`'s doc) —
applied rules 1–8 only and never read `cnf` at all, because it had no
transport to ask for a peer certificate. A guard written directly on it, per
that doc, therefore accepted a certificate- or DPoP-bound token — a device
token from `authenticateDevice()` among them — as an ordinary bearer
credential, even though `authenticateRequest` (and so `axiamMiddleware`/
`axiamPlugin`) was by then already safe. `verifyAccessToken` now takes an
optional third `proofs` argument — the same shape `authenticateRequest`
takes and forwards straight through — and defaults it to `{}` (no evidence),
so a bound token is refused unless the caller supplies matching evidence.
Internally it reuses `verifyTokenBinding`, the same function
`authenticateRequest` and a hand-rolled guard call, so local verification
never disagrees with itself about whether a token is a bearer token. See the
CHANGELOG's `[Unreleased]` Breaking entry.

Because the `/oauth2/jwks` trust anchor is **organization-wide**, the session guarding a
resource server must be configured with the tenant **UUID** (`tenantId`), since that is
what the `tenant_id` claim carries. `expectedIssuer` is optional and unset by default.

**A guard states its audience (contract 1.75 rule, H-059).** `axiamMiddleware`, `requireAuth`,
`axiamPlugin` and `requireAuthHook` throw a `ValidationError` when they are built without
`expectedAudience`, and `verifyAccessToken` / `authenticateRequest` reject the call with the same
error. `expectedAudience` takes one value or an array (the token's `aud` must contain one of them):
`'axiam:user'` for a resource server that serves people, `'axiam:m2m'` for one that serves
machines, or your own resource URI. A blank value or an empty array counts as unset. No default is
filled in. `acceptAnyTenantAudience: true` opts out: the guard then admits an access token of this
tenant whatever it was issued for, one minted for another resource server or a machine included;
it cannot be combined with `expectedAudience` or `resourceMetadataUrl`. A client that builds no
guard needs neither option.

**A UMA permission token is not a sign-in (§10.1 rule 14).** The guards answer `401` to a token
with a `permissions` claim. A UMA resource server sets `acceptPermissionTokens: true` beside
`expectedAudience: 'axiam:user'`; the identity then carries `permissions` (the unexpired
entries) and no `roles` or `scopes`. **A handler behind the bare guard must look at that list**:
reaching it proves only that the token is genuine. `requireAccess` admits such an identity only
for a `(resource, action)` pair on the list, and still asks the server; `requireRole` and
`requireScope` answer `403`.

```ts
const client = createNodeClient({
  baseUrl: 'https://iam.example.com',
  tenantId: '…-uuid-…',           // §10.1 rule 4, compared against the tenant_id claim
  expectedAudience: 'axiam:user', // §10.1 rule 6, required for a guard
});
app.use(axiamMiddleware(client.session));
```

`verifier.verifySignatureOnlyUnchecked(token)` is the §10.1 raw signature-only primitive,
for integrators implementing their own policy. It checks the signature and nothing else —
never use it to guard a route.

See [`CONTRACT.md`](./CONTRACT.md) for the full cross-language behavioral contract.

## Install

```bash
npm install axiam-sdk@^1.1.2
```

From 1.0.0 the SDK is stable and follows semantic versioning: a breaking change to its
public API waits for the next major version. A contract record may add a member or widen a
type in a **minor** release (a new management namespace, an optional request member, a wider
union); **a removal waits for 2.0.0**. Releases are published on npm's `latest`
dist-tag, so a bare `npm install axiam-sdk` resolves the newest one.

Every entry works with `import` and with `require('axiam-sdk')`, and has types for both (TypeScript
`moduleResolution` `nodenext`, `node16` or `bundler`; the older `node` finds the main entry only).
`require` of `/node`, `/grpc` and, with NestJS 12, `/nestjs` needs Node 22.12 or later, because these
entries depend on packages that are ES modules only. Up to 1.7.1 `require` gave an empty object or an
error, and ES module projects got no types.

`instanceof` works across entries, for the error classes and `Sensitive`: an error of a client made
with `createNodeClient` of `axiam-sdk/node` is an `instanceof` the `AuthError` of `axiam-sdk`, and
`/node` exports the error classes too. Up to 1.7.1 it was not. One thing does not cross entries: the
TLS settings of a session. With `customCa` or `clientCert`, take `createOidcClient` from the entry that
made the session (`axiam-sdk/node`), or its key set request does not trust your CA and every login is
refused.

## Supported Node versions

| | Version | Why this one |
|---|---|---|
| **Floor** | 22 | The oldest release line still receiving security fixes. Node 18 went EOL 2025-04-30 and Node 20 on 2026-04-30. `engines.node` is `>=22`. |
| **Newest** | 26 | The current release line (out 2026-05, promoted to LTS 2026-10), and the line `@types/node` is pinned to. |

Node 24 (Active LTS) sits between the two and is supported.

**The SDK is built against the floor, and runs on everything up to the newest.**
Those are two different claims, and CI proves each separately: the gating
matrix in `sdk-ci-typescript.yml` runs `build`, `typecheck`, the full test
suite and the package check (`require`, `import` and the types of every entry) on **22 and on 26**. The floor leg
is what stops a Node 24-only built-in from slipping in; the newest leg is what
catches a removal, and is the runtime `tsc` is typechecking against. A line
between two green legs is interpolation, which is why the matrix is two legs
rather than four — the runtime-independent gates (bundle-grep, the token-leak
and TLS-lint greps, `npm audit`, the docs gate and the publish dry-run) run
once, on the floor.

If you are on a newer runtime than the floor you need do nothing: the
published bundle targets ES2022 and is forward-compatible, and the newest leg
is the evidence.

The browser persona (`axiam-sdk/browser`) has no Node floor at all — it needs
a runtime with `fetch`, `crypto.subtle` and `TextEncoder`, which every
currently supported browser has.

`test/core/versionPolicy.test.ts` fails the build if `engines.node`, the
`@types/node` pin and the CI matrix ever stop agreeing. They are three
independent declarations of the same fact and nothing else compares them —
before that test existed, all three disagreed at once.

## Two personas, tree-shaken subpath entries

`axiam-sdk` ships as **one package with two personas**, each reachable through its own
`package.json` subpath so a bundler only pulls in the transport code the caller actually
imports (proven in CI by the SC#1 bundle-and-grep gate — a `/rest`-only browser bundle
never contains `@grpc/grpc-js` or `amqplib`):

| Entry point            | Persona                    | Contents                                                                 |
|-------------------------|-----------------------------|---------------------------------------------------------------------------|
| `axiam-sdk` / `axiam-sdk/rest` | Browser + Node, REST-only  | `AxiamClient`: `login`/`verifyMfa`/`refresh`/`logout`, `can`/`batchCheck` over the FND-04 REST authz endpoint |
| `axiam-sdk/browser`     | Browser only                | The WebAuthn **platform ceremony** — `webauthnRegister`/`webauthnSetupRegister`/`webauthnLogin`/`webauthnDiscoverableLogin` over `navigator.credentials` (CONTRACT.md §24.6b). The relying-party operations themselves are on `AxiamClient` in `/rest` and work in Node too. |
| `axiam-sdk/grpc`        | Node only                   | Everything in `/rest` plus `AuthzGrpcClient.checkAccess`/`batchCheck` and `UserInfoGrpcClient.getUserInfo` over gRPC, the Node persona (`createNodeSession`), and the local-JWKS verifier |
| `axiam-sdk/amqp`        | Node only                   | `consume()` — HMAC-verified AMQP audit/authz event consumer, and `AuthzRequester` / `AuthzResponseVerifier` for authorization over AMQP with the signed `AuthzResponse` (CONTRACT.md §8) |
| `axiam-sdk/node`        | Node only                   | The Node persona (`createNodeSession`/`createNodeClient`, cookie jar + local-JWKS verifier) plus the **OIDC/SSO relying-party helpers** — `OidcClient`, `MemoryOidcStateStore`, PKCE primitives (CONTRACT.md §12) |
| `axiam-sdk/middleware`  | Node only                   | `axiamMiddleware` (Express) / `axiamPlugin` (Fastify) — shared local-JWKS verify core (CONTRACT.md §10) — plus `requireAuth`/`requireAccess`/`requireRole`/`requireScope` declarative route guards (CONTRACT.md §11) and the `oidcLoginHandlers`/`oidcLoginPlugin` "Login with AXIAM" routes (CONTRACT.md §12) |
| `axiam-sdk/nestjs`      | Node only, optional         | `@RequireAccess`/`@RequireAuth`/`@RequireRole` metadata decorators + `AxiamGuard` (CONTRACT.md §11, Tier 2) |

**Browser code should only ever import from `axiam-sdk` or `axiam-sdk/rest`.** Importing
`axiam-sdk/grpc`, `axiam-sdk/amqp`, or `axiam-sdk/middleware` pulls in Node-only
dependencies (`@grpc/grpc-js`, `amqplib`, `jose`'s Node crypto, `express`/`fastify` types)
that do not belong in a browser bundle.

## Construction

`tenantSlug` (or `tenantId`) is a non-optional constructor parameter (CONTRACT.md §5) —
there is no default tenant:

```typescript
import { AxiamClient } from 'axiam-sdk';

const client = new AxiamClient({
  baseUrl: 'https://iam.example.com',
  tenantSlug: 'acme',
  // Organization context is required for login/refresh — a tenant slug is only
  // unique within an organization (CONTRACT.md §5.1). Pass orgSlug (or orgId).
  orgSlug: 'acme',
  // customCa is optional — PEM-encoded CA cert for self-signed dev environments (§6)
  // customCa: pemString,
});
```

### `https` only, and what a custom CA does (§6, contract 1.77)

Every address the SDK sends a request to must be `https`: `baseUrl`, the gRPC target (`https` or
`grpcs`), `jwksUri`, the revocation feed, the SSF addresses and every endpoint a discovery document
names. `http` (`grpc`) is accepted only for a loopback host: `localhost`, `127.0.0.0/8` or `[::1]`.
There is no opt-out; `allowInsecure` no longer has an effect. A configured address is refused when
the client, verifier or feed is built, a discovered one before the first request to it.

`customCa` (AMQP: `caCert`) **adds** its certificates to the trust store Node would use anyway
(`NODE_EXTRA_CA_CERTS` and `--use-openssl-ca` included), on REST, JWKS, gRPC, AMQP and the feed. It
changes nothing else: the host name is still checked. In a browser the platform owns TLS and
`customCa` has no effect. A `fetchImpl` you give `RevocationFeed` answers for its own TLS.

### mTLS / client certificates (Node only)

For IoT devices and service accounts authenticated by **mutual TLS** (CONTRACT.md §6.1),
pass a PEM client-certificate chain and its PEM private key. The identity is presented on
**both** the REST and gRPC transports of the same client. Presenting a client certificate
**never** relaxes server verification — strict TLS stays on.

`AuthzGrpcClient`, `UserInfoGrpcClient` and `TokenGrpcClient` take `customCa`, `clientCert`
and `clientKey` from the session they are built on, so they need not be passed again. Values
passed to the gRPC client win:

- `clientCert` and `clientKey` are replaced as a pair. Passing only one of them throws; it is
  never completed from the session.
- A `customCa`, the session's or one passed to the gRPC client, is added to the default trust
  roots, as on REST.

The session's identity is presented to the gRPC client's `baseUrl`, whatever its host and port.

Each gRPC call has a deadline: `callTimeoutMs` of the client, by default the session's
`requestTimeoutMs` (30 s). `0` sets none.

```typescript
import { readFileSync } from 'node:fs';
import { AxiamClient } from 'axiam-sdk';

const client = new AxiamClient({
  baseUrl: 'https://iam.example.com',
  tenantSlug: 'acme',
  orgSlug: 'acme', // organization context required for login/refresh (CONTRACT.md §5.1)
  clientCert: readFileSync('device.crt', 'utf8'), // PEM certificate chain
  clientKey: readFileSync('device.key', 'utf8'),  // PEM private key (PKCS#8 or PKCS#1; RSA, Ed25519, ECDSA P-384 or P-521)
  // customCa: readFileSync('ca.crt', 'utf8'),     // optional server-trust CA (§6)
});
```

- `clientCert` and `clientKey` are **all-or-nothing** — providing exactly one throws at
  construction, and each is validated to be PEM-shaped (as `customCa` is).
- The private key is secret material: it is passed straight to the Node TLS stack and is
  never retained on a public property, logged, or serialized (CONTRACT.md §7).
- **Node only.** Browsers cannot present a client certificate from JavaScript, so the
  browser build validates the PEM shape then ignores `clientCert`/`clientKey` — exactly as
  it already ignores `customCa`.

#### The mTLS device login, `authenticateDevice()` (§6.1 rules 6–10, contract 1.51)

A client built with `clientCert`/`clientKey` above authenticates by presenting that
certificate, rather than a username and password:

```ts
const device = new AxiamClient({
  baseUrl: 'https://iam.example.com',
  tenantSlug: 'acme',
  clientCert: readFileSync('device.crt', 'utf8'),
  clientKey: readFileSync('device.key', 'utf8'),
});

const token = await device.authenticateDevice(); // POST /api/v1/auth/device, no body
// token.accessToken: Sensitive<string>, token.tokenType === 'Bearer', token.expiresIn
await device.management.serviceAccounts.list(); // adopted: carries Authorization: Bearer
```

- **Reachable only on a client built with a certificate.** Calling it on one that was not
  fails client-side with `AuthError` and **zero wire calls** — the server would answer
  `401` in any case, so going to the wire earns nothing.
- **Adopted like a `login()` result.** It replaces the session held before (cookies, CSRF
  token and remembered identifiers), as `loginClientCredentials({ adoptAsCredential: true })`
  does, so use two clients to hold a user session and a service credential. Every subsequent same-origin request carries the
  token as `Authorization: Bearer`, and withholds any cookie a previous session on the same
  client left behind — the server reads the `axiam_access` cookie *before* the
  `Authorization` header, so a stale one would otherwise silently win.
- **There is no refresh token.** A device re-authenticates by calling
  `authenticateDevice()` again — one TLS handshake. A later `401` on the adopted token
  surfaces as `AuthError` without a refresh attempt, on REST and gRPC alike — gRPC calls
  send the device token too (not the cookie-jar-synced one) once it is adopted.
- **Held until replaced.** `logout()` discards it and sends nothing (the token names no session at
  the server; the same holds for an adopted client-credentials token); `refresh()` does not clear
  it. An application that holds a refresh token from CIBA or the device grant ends that grant
  with `revoke`; `logout()` does not. Any later
  session-establishing call replaces it with its own session: `login()`, `verifyMfa()`,
  `loginOpaque()`, a WebAuthn authentication, an SSO/federation completion,
  `loginClientCredentials({ adoptAsCredential: true })`, or another `authenticateDevice()`
  call. A **refused** re-authentication over `authenticateDevice()` leaves the previously
  adopted device credential exactly as it was — it does not fail into "no credential at
  all".
- **Every refusal is a `401`** — unknown, untrusted, expired, revoked or unbound
  certificate, or a `Server`-type certificate — mapped to `AuthError` verbatim. The route is
  rate-limited per client IP; a `429` maps to `NetworkError`, not `AuthError`, and is never
  retried.
- **The token is certificate-bound** (`cnf.x5t#S256`) — see the §10.1 rule 9 section below
  for what that means for anything that verifies it.

`examples/device_login.rs`-style RFC 8628 device-code polling
(`axiam-sdk/node`'s `deviceLogin`/`deviceAuthorize`, CONTRACT.md §14) is a completely
different flow — a *human* completes it on a second screen. This is the machine-only mTLS
login; the two are unrelated beyond sharing the word "device".

#### RFC 8705 §5 `mtls_endpoint_aliases` (contract 1.40, CONTRACT.md §21.3 rule 2)

A TLS listener decides whether to ask for a client certificate during the handshake,
before it has seen a byte of HTTP, so "request one on `/oauth2/token` but not on
`/oauth2/authorize`" is not something a single listener can do. A deployment that wants
both runs two — and `mtls_endpoint_aliases` in the discovery document is how the second
one is named.

Once the client above is built with a `clientCert`, every request it makes presents that
certificate, so the §12 helpers **prefer the alias** over the top-level entry of the same
name wherever the document publishes one:

| Operation | Endpoint aliased |
|---|---|
| `oidcExchange`, `oidcRefresh`, `loginClientCredentials`, `tokenExchange`, `umaExchangeTicket` | `token_endpoint` |
| `introspect` | `introspection_endpoint` |
| `revoke` | `revocation_endpoint` |
| `deviceAuthorize` | `device_authorization_endpoint` |
| `oidcPar` | `pushed_authorization_request_endpoint` |
| `cibaInitiate` | `backchannel_authentication_endpoint` |

Three things this deliberately does **not** do:

- **An absent `mtls_endpoint_aliases` is not an error.** It means "this deployment
  terminates mutual TLS on the issuer's own host", so the conventional endpoints keep
  being used. A deployment running `client_auth = optional` on one listener serves both
  populations there and correctly publishes nothing.
- **No alias is ever synthesised.** Only the seven endpoints CONTRACT.md §21.3.1's vector
  aliases can be — `token_endpoint`, `introspection_endpoint`, `revocation_endpoint`,
  `device_authorization_endpoint`, `pushed_authorization_request_endpoint`,
  `userinfo_endpoint` and CIBA's `backchannel_authentication_endpoint` — never
  `authorization_endpoint`, `end_session_endpoint` or `jwks_uri`. The
  first two are front-channel and the third is public key material; sending a browser to
  an mTLS host raises a native certificate-chooser dialog most users cannot answer.
- **`issuer` does not move.** It is an identifier, not an endpoint. §12.4 rule 3 still
  requires a token's `iss` to equal the document's `issuer` by exact string comparison,
  including for a token minted at an alias endpoint — the expected issuer is never derived
  from the host that was called.

A client without a `clientCert` keeps using the top-level endpoints even when the document
publishes aliases: the alias exists for the handshake, and there is no handshake to make.

#### A malformed alias is refused, never fallen back from (contract 1.43)

An alias that is *present* and cannot carry a certificate throws rather than reverting to
the top-level endpoint. Falling back looks like the safe answer and is the dangerous one:
the caller asked to authenticate with a certificate, the operator published something
unusable, and sending the certificate to the front-channel host authenticates nothing
while appearing to work.

Two defects, each a refusal on its own — **not an absolute URL**, and **a scheme weaker
than the top-level endpoint the alias replaces**. The second compares like with like: an
alias substitutes for exactly one endpoint, so `https` → `http` is a downgrade while
`http` → `http` is a development deployment and is accepted.

A client with no `clientCert` never reads the member at all, not even to validate it, so a
deployment whose aliases are malformed cannot break the clients that never use them.

### §10.4 the session-revocation feed (contract 1.44, opt-in)

§10.2 records the gap this narrows: local verification proves a token was issued and has
not expired, never that the session behind it still exists. A logout or a role removal
does not reach a token already in a caller's hands until it expires — up to fifteen
minutes. The documented answer has been "route the decision through gRPC introspection
instead", which is correct and costs a round trip **per request**.

A deployment whose gRPC checks run with strict revocation (`AXIAM__GRPC__STRICT_REVOCATION=true`)
refuses there, with `UNAUTHENTICATED`, what REST refuses: a user's token whose session is over or
cannot be read, and a user's token that names no session, such as one of the device grant.

A deployment can publish `GET /oauth2/revocations`: the hashed ids of sessions revoked
within the last access-token lifetime. Attach a poller and the guard rejects a revoked
session within **one poll interval** instead, for one cacheable fetch per interval:

```typescript
import { RevocationFeed } from 'axiam-sdk/node';

const session = {
  jwksVerifier,
  tenantHeaderValue: tenantId,
  revocationFeed: new RevocationFeed('https://iam.example.com'),
};
```

Behind a private CA, give the feed the same certificate as the client:
`new RevocationFeed(url, { customCa })`. The URL must be `https` (`http` on loopback only).

**It is not a control, and every property follows from that.** It is off unless you set
one. Only the first fetch is waited for, and for at most 5 s; afterwards a set that is due is
refreshed in the background, one fetch at a time, and `authenticateRequest` reads what is held.
A held set is dropped after the document's `ttl` without a good fetch. Three failures in a row are
reported once, as is the recovery (`logger`, by default `console.warn`). And it **never fails closed**: an unreachable
feed, a non-`200`, a body that does not parse, or an `alg` this build does not know all
behave exactly as no feed at all — not as an empty list, which would assert that nothing
has been revoked and is a guard silently honouring no revocations while appearing to
honour them. Every §10.1 rule runs first and still decides; the feed can only ever turn an
accept into a reject.

A token with no `sid` — a client-credentials token, an RPT, a token exchange — is never
matched against it. There is no session behind one, and hashing `jti` instead would match
nothing while looking like it worked.

The poll interval defaults to 30 seconds and is clamped to a 15-second floor; the cached
set is bounded, and a document larger than the bound is treated as unusable rather than
truncated — a truncated set is a guard that admits some revoked sessions and reports none.

## Usage per persona

### Browser — login + authz (`axiam-sdk` / `axiam-sdk/rest`)

```typescript
import { AxiamClient } from 'axiam-sdk';

const client = new AxiamClient({ baseUrl: 'https://iam.example.com', tenantSlug: 'acme', orgSlug: 'acme' });

const result = await client.login(email, password);
switch (result.status) {
  case 'mfa_required': {
    const code = await promptForMfaCode(result.availableMethods);
    const final = await client.verifyMfa(result.mfaToken, code);
    if (final.status === 'authenticated') console.log(`Authenticated as ${final.user.username}`);
    break;
  }
  case 'authenticated': {
    console.log(`Authenticated as ${result.user.username}`);
    break;
  }
}

// Single access check (REST-backed, browser-safe)
const allowed = await client.can('read', 'doc:1');

// Batch check — results preserve input order
const decisions = await client.batchCheck([
  { action: 'read', resourceId: 'doc:1' },
  { action: 'write', resourceId: 'doc:1' },
]);
```

Tokens arrive exclusively via `httpOnly` `Set-Cookie` — no raw session token is ever
exposed to application code. CSRF forwarding (cookie double-submit, CONTRACT.md §3) and
single-flight refresh (CONTRACT.md §9) are handled automatically.

In a browser the platform owns those cookies, their expiry included: the SDK neither reads nor
keeps them, and sends the refresh cookie the browser still holds. The tenant and organization UUIDs a
refresh needs come from the sign-in response (password, MFA, OPAQUE, passkey setup) and live as long
as the client object. After a page reload, or after a passkey or federation sign-in, configure
`tenantId` and `orgId`, or sign in again.

**Two tabs that share the cookies** can refresh at the same moment. The refresh token is used once, so
one of the two is refused and its call ends with an `AuthError`, although the other tab has just renewed
the session. The SDK does not repeat the request by itself. After an `AuthError` from a refused refresh
the application may send **its own request once more** before it signs the person out; if that fails
too, the session is over.

### Node — gRPC authz (`axiam-sdk/grpc`)

```typescript
import { AuthzGrpcClient, createNodeSession } from 'axiam-sdk/grpc';

const session = createNodeSession({ baseUrl: 'https://iam.example.com', tenantSlug: 'acme' });
const grpcClient = new AuthzGrpcClient(session, { baseUrl: 'https://iam.example.com' });

const decision = await grpcClient.checkAccess({
  tenantId: 'tenant-1',
  subjectId: 'user-1',
  action: 'read',
  resourceId: 'doc:1',
});

grpcClient.close();
```

Messages are protobuf, encoded by the code generated from `proto/axiam/v1`. Up to 1.7.1 the gRPC
clients sent JSON, which no AXIAM server accepts: every call failed with `13 INTERNAL`.

The gRPC channel is constructed once and reused; `UNAUTHENTICATED` responses transparently
share the same single-flight refresh guard as the REST persona (CONTRACT.md §9).

**IP-address targets.** A `baseUrl` may name the server by an IPv4 or IPv6 literal
(`https://10.0.0.5:50051`, `https://[::1]:50051`). The SDK then sends no TLS ServerName (RFC 6066 §3
forbids an IP there, and Node 26 refuses one, which grpc-js would otherwise send) and verifies the
server certificate against that IP, so the certificate must carry it as an `IP:` subject alternative
name. Verification is as strict as for a hostname (CONTRACT.md §6).

#### gRPC userinfo (`UserInfoGrpcClient.getUserInfo`, CONTRACT.md §1.1)

`getUserInfo` is a **gRPC-only** operation (contract 1.3) — the low-latency counterpart of
the server's REST `/oauth2/userinfo` endpoint. It takes no arguments; the caller's identity
is derived server-side from the bearer token. It reuses the same channel, auth + `x-tenant-id`
metadata interceptor, and single-flight refresh guard as `AuthzGrpcClient` (a co-located
client built from the same session shares the pooled connection).

```typescript
import { UserInfoGrpcClient, createNodeSession } from 'axiam-sdk/grpc';

const session = createNodeSession({ baseUrl: 'https://iam.example.com', tenantSlug: 'acme' });
// ... after a successful login() on an AxiamClient sharing this session ...
const userInfoClient = new UserInfoGrpcClient(session, { baseUrl: 'https://iam.example.com' });

const info = await userInfoClient.getUserInfo();
// info: { sub, tenantId, orgId, email?, preferredUsername? }
// email is present only with the "email" scope, preferredUsername only with "profile".

userInfoClient.close();
```

Calling `getUserInfo()` with no token present raises `AuthError` client-side, without a wire
call (CONTRACT.md §1.1). A `UNAUTHENTICATED` response drives exactly one refresh + one retry,
identical to `checkAccess`.

#### gRPC token validation (`TokenGrpcClient`, CONTRACT.md §1.1.1, §10.3, contract 1.51)

`validateToken`/`introspectToken` wrap `axiam.v1.TokenService`, the operations §10.3
requires so an SDK validating a token over gRPC has somewhere to read `cnf` from at all.
Same channel/interceptor/refresh machinery as `AuthzGrpcClient`/`UserInfoGrpcClient`:

```typescript
import { TokenGrpcClient, createNodeSession } from 'axiam-sdk/grpc';
import { verifyTokenBinding } from 'axiam-sdk/node';

const session = createNodeSession({ baseUrl: 'https://iam.example.com', tenantSlug: 'acme' });
// ... after a successful login() on an AxiamClient sharing this session ...
const tokenClient = new TokenGrpcClient(session, { baseUrl: 'https://iam.example.com' });

const result = await tokenClient.validateToken(inspectedToken); // Sensitive<string> | string
if (result.valid) {
  // §10.3 rule 2: valid: true is NOT "usable as presented" — verify possession
  // against THIS caller's own connection before treating it as usable.
  verifyTokenBinding({ cnf: result.cnf }, { certificateThumbprint: peerCertThumbprint });
}

tokenClient.close();
```

- **Two tokens, kept apart.** The caller's own token authenticates the call, through the
  interceptor, exactly as `checkAccess`/`getUserInfo` do. The token being inspected travels
  in the request message and is a required argument — it can never silently fall back to
  the caller's own.
- **`cnf` converts to the same `CnfClaim` the REST §10 middleware uses** —
  `result.cnf`/`introspectToken`'s result feed directly into `verifyTokenBinding`/
  `verifyCertificateBinding`, so gRPC validation and local REST verification cannot
  disagree about whether a token is a bearer token (§10.3 rule 1).
- **Boundness comes from `cnf` alone, never `token_type`** — a certificate-bound token is
  reported `"Bearer"` too.
- The caller may be a user's session or an adopted bearer token, such as that of
  `loginClientCredentials({ adoptAsCredential: true })`. With neither, both calls raise `AuthError`
  client-side, with zero wire calls.

### Node — AMQP consumer (`axiam-sdk/amqp`)

```typescript
import { consume, Sensitive } from 'axiam-sdk/amqp';

// An unset variable gives an empty key, which consume() refuses before it connects.
const signingKey = new Sensitive(Buffer.from(process.env.AXIAM_AMQP_SIGNING_KEY ?? '', 'hex'));

await consume(
  // §8b: amqps:// only, enforced — a plaintext URL is refused before a socket
  // opens, and there is no fallback for it to take.
  'amqps://localhost:5671',
  'axiam.audit.events',
  signingKey,
  async (event) => {
    // Only a verified event ever reaches this closure — HMAC-SHA256
    // signature checked and stripped by the SDK before your handler runs
    // (CONTRACT.md §8). Verification failures are nacked-without-requeue.
    // Verified over the received bytes: the body must start with `{`, end in
    // the `hmac_signature` member and have exactly the configured type's
    // members in order (§8 step 2; a byte-order mark is refused, never
    // stripped). An unsigned message is always refused; there is no lenient mode.
    console.log('verified audit event:', event);
  },
  {
    tenantId,                         // this consumer's OWN tenant: named in every discard event
    eventType: 'AuditEventMessage',   // the ONE type consumed; any other layout is `malformed`
    // Optional. The PEM bundle for a privately issued broker certificate — the
    // common in-cluster case (§8b rule 2), and the only TLS knob this SDK has.
    tls: { caCert: readFileSync('/etc/axiam/broker-ca.pem', 'utf8') },
  },
);
// Every discard (nack without requeue) logs ONE warning event with exactly `timestamp`, `exchange`,
// `routingKey`, `tenantId` and `reason` (`malformed` | `unsigned` | `signature` | `key_version` |
// `stale` | `replay`) — never a signature, a nonce, a key or the body. To consume both event types,
// run two consumers, each typed.
// A correctly signed message whose `tenant_id` is not `tenantId`, compared as UUIDs, is discarded as
// `malformed`: every holder of the tenant's subkey can sign, so the signature alone does not show which
// tenant a message is for. A `tenantId` that is not a UUID is refused when the consumer starts.
```

#### Authorization over AMQP — `AuthzRequester` (contract 1.68, §8)

The server signs every `AuthzResponse` with the requester's tenant subkey and binds it to the
request (`tenant_id`, `nonce`, `correlation_id`). `AuthzRequester` publishes the request and
accepts only that signed answer:

```typescript
import { connectAuthzRequester, Sensitive } from 'axiam-sdk/amqp';

const authz = await connectAuthzRequester('amqps://broker.example.com:5671', {
  tenantId,                                // your OWN tenant (UUID)
  subkey: new Sensitive(tenantSubkey),     // the tenant's HKDF-derived AMQP subkey, key_version 2
  timeoutMs: 5_000,                        // default 10 s
});
const decision = await authz.check({ subjectId, action: 'documents:read', resourceId });
if (decision.allowed) { /* … */ }
await authz.close();
```

Each request goes to `axiam.authz.request` with a fresh random `correlation_id` and `nonce`, and
`reply_to` names a private queue (exclusive, auto-delete, broker-named `amq.gen-…`) only this
requester consumes — the signature proves only "a holder of the tenant subkey", which every producer
of the tenant is, so the private queue is what keeps another same-tenant service from reading or
answering in your place (§8 trust boundary). An answer that does not verify, names another tenant,
or matches no outstanding request is nacked without requeue and the check keeps waiting; with no
verified answer it rejects with `NetworkError` at the timeout. A deny is a decision
(`allowed: false`, `reasonCode`), not an error. `createAuthzRequester(channel, options)` takes an
existing amqplib channel instead. If your own channel or transport names the reply queue itself, the
operator must list that queue in `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`; otherwise AXIAM answers on the shared
queue and every check times out.

The AMQP authorization requester requires AXIAM 1.4.0 or later (contract 1.68). Such a
server signs every authorization response with the tenant's AMQP subkey and answers on the
requester's private `reply_to` queue. An older server ignores `reply_to` and answers,
unsigned, only on the shared `axiam.authz.response` queue, which this requester never reads:
against it every check times out. There is no option to accept unsigned responses (CONTRACT 1.69
§8): no AXIAM server sends one to a reply queue, so an unsigned response can only have been
published by someone else, and it is discarded and logged. During a rolling upgrade from an older
server, use REST or gRPC authorization until every replica runs AXIAM 1.4.0 or later.

Every discarded answer logs one warning on `axiam_sdk.security` carrying `timestamp`, `exchange`
(`""` for the default exchange), `routingKey` (the requester's reply queue), `tenantId` (the
requester's own tenant, never the one the answer claims) and `reason`; the event never carries a
signature value, a `nonce` or any member read from the discarded body.

`AuthzResponseVerifier` is the verification step on its own, for an application that publishes its
requests itself. A broker confirm of the publish still says nothing about AXIAM having decided
(§8, minimal profile).

#### Transport security (§8b)

`consume()` and `reactorServe()` both require `amqps://` and enforce it before
any socket is opened. HMAC signing (§8) gives authenticity and replay
protection across broker hops; TLS gives confidentiality. Both are required and
neither substitutes for the other — a signed `AuthzRequest` still names its
subject, resource and action in cleartext on an unencrypted wire.

| Option | Meaning |
|---|---|
| `tls.caCert` | PEM bundle for a privately issued broker certificate. Omit for a publicly issued one (Node's bundled roots verify it). |
| `tls.clientCert` + `tls.clientKey` | Mutual TLS toward the broker. All-or-nothing: half an identity is rejected before dialling. |

There is deliberately no verification-skip option, under any name (§8b rule 4).
A switch like that appears in a dev compose file, works, and travels unchanged
into production, where it turns TLS into an expensive no-op against precisely
the attacker TLS exists to stop. `caCert` covers the legitimate reason people
reach for one.

#### Minimal profile (contract 1.60, §8)

A server running in the **minimal profile** (`AXIAM__AMQP__ENABLED=false`) reads no AMQP
queue: it does not consume `axiam.authz.request` or `axiam.audit.events`, whatever a broker
holds. **A broker confirm is not evidence that AXIAM saw a message** — a publisher confirm, or
the broker's `basic.ack` of a publish, means only that the broker accepted it, never that
AXIAM decided the request or recorded the event. This SDK does not treat one as such. Against
a minimal-profile server use REST or gRPC; `GET /health` reports `profile: minimal` and lists
`amqp_authz` and `amqp_audit_ingestion` under `unavailable`.

### Node — reactors, AMQP extension actors (`axiam-sdk/amqp`, CONTRACT.md §22)

A **reactor** is an external process that subscribes to named hook events on the AMQP bus and
answers back — allow, deny, or a field-allow-listed mutation — inside a timeout the server
declared. It is AXIAM's answer to Zitadel Actions and Keycloak SPIs, and the difference is the
whole design: those load third-party code *into* the authorization server, and this keeps it
outside, reachable only through a signed reply schema the server validates before it believes
a word of it.

```typescript
import { Sensitive } from 'axiam-sdk/amqp';
import { REACTOR_EVENTS, allow, deny, mutate, reactorServe } from 'axiam-sdk/amqp';

const signingKey = new Sensitive(Buffer.from(process.env.AXIAM_AMQP_SIGNING_KEY_HEX ?? '', 'hex'));

await reactorServe(
  {
    amqpUrl: 'amqps://reactor:secret@broker.example.com:5671',
    tenantId: '11111111-1111-1111-1111-111111111111',
    reactorId: '99999999-9999-9999-9999-999999999999',
    signingKey, // the tenant's HKDF-derived AMQP subkey, never the master key
  },
  (event) => {
    switch (event.event) {
      // token.pre_issue is mutable — the `ext.` namespace, and nothing else.
      case REACTOR_EVENTS.TOKEN_PRE_ISSUE:
        return mutate({ 'ext.cost_center': '42' });
      // login.post_auth is veto-only, plus step-up.
      case REACTOR_EVENTS.LOGIN_POST_AUTH:
        return deny('embargoed region');
      default:
        return allow();
    }
  },
);
```

#### Binding handlers per event (§22.14)

The `switch` above is the shape every multi-event reactor grows, and its `default:` arm —
`return allow()` — answers on behalf of code that never ran. That is the defect §22.10
rule 2 forbids the *runtime* from committing, relocated into your file where the rule does
not reach it: an operator who set `fail_closed` on the registration has it defeated there.

`reactorHandlers` is §22.14's declarative form, in the spirit of the §11 declarative
authorization helpers:

```typescript
import { REACTOR_EVENTS, reactorHandlers, reactorServe } from 'axiam-sdk/amqp';

await reactorServe(
  options,
  reactorHandlers({
    [REACTOR_EVENTS.TOKEN_PRE_ISSUE]: (event) => mutate({ 'ext.cost_center': '42' }),
    [REACTOR_EVENTS.LOGIN_POST_AUTH]: async (event) => deny('embargoed region'),
  }),
);
```

- **A misspelled event is a compile error**, because the map's key type is
  `ReactorEventName` — and it is re-checked at runtime for JavaScript callers, who get no
  such help. That runtime check is also how the three hot-path operations §22.7 excludes are
  refused: they are in no registry row.
- **An unbound event abstains** — no reply, and the registration's `failure_policy` decides
  (§22.8), exactly as it decides a timeout. Never a synthesized `allow`.
- Several maps may be passed (`reactorHandlers(tokenHandlers, loginHandlers)`) so handlers
  can be split across modules; binding the same event twice throws rather than silently
  overwriting.

It is pure sugar: the value it produces is exactly the `ReactorHandler` `reactorServe`
already takes. It opens nothing, verifies nothing, signs nothing, does not filter a patch,
and a handler's own rejection reaches the runtime unchanged so nothing is published.

See [`examples/reactor/index.ts`](examples/reactor/index.ts) for a complete three-hook reactor
with graceful shutdown and a telemetry hook.

#### The five hookable events, and their allow-lists

| Event | Mutable | Complete allow-list | Default failure policy |
|---|---|---|---|
| `token.pre_issue` | yes | the **`ext.`** namespace only | `fail_open` |
| `login.post_auth` | no | — (veto, or `require_mfa`) | `fail_closed` |
| `user.pre_create` | yes | `username`, `email`, `metadata.` | `fail_closed` |
| `user.pre_update` | yes | `username`, `email`, `metadata.` | `fail_closed` |
| `grant.pre_assign` | no | — (veto only) | `fail_closed` |

A `grant.pre_assign` payload names the change in `grantee_kind` (`user`, `service_account`,
`group`, and since AXIAM 1.10.0 `role`, `group_members`, `role_scope`, `deny_removal`,
`permission_action`, `resource_parent`, `scope_name`). **Answer `deny` for a value you do not
know**, as [`examples/reactor`](examples/reactor/index.ts) does; otherwise a handler can approve a
change it did not understand.

An entry ending in `.` is a **namespace prefix** and needs at least one character after the
dot: `ext.` admits `ext.department` and `ext.a.b.c`, and refuses `ext.` itself, `ext`, `extra`,
`external_id` and `evil.ext.department`. So a reactor can never reach `sub`, `aud`, `exp`,
`scope` or any other standard claim — a **correctly signed** reply setting `sub` is refused
exactly as a forged one is.

Registrations that name no `failure_policy` get **the strictest default among their events**,
in either array order — `defaultFailurePolicyFor([...])` computes it, and "take the first
event's default" is specifically what §22.8 forbids, because it lets the order of a JSON array
decide whether an unreachable fraud check passes.

#### `authz.check` is not hookable, and this SDK does not pretend otherwise

`authz.check`, `authz.check_batch` and `token.introspect` are absent from `EVENT_REGISTRY`,
from `REACTOR_EVENTS` and from every example here (§22.7, a normative MUST NOT). A reactor
round-trip is milliseconds; the check path's budget is microseconds. An application that needs
external input on an authorization decision writes a **deny grant**, which the engine
evaluates in the hot path at hot-path cost — and there is deliberately no client-side
interceptor in this SDK offering itself as the reactor equivalent.

#### What the runtime guarantees

- **Both directions are signed.** The server signs the event with the tenant's HKDF-derived
  AMQP subkey; the reactor signs its reply with the same key. An unsigned or stale reply is
  not a weak reply — the server discards it as though the reactor had never answered. Every
  event is verified *before* your handler is called, in this order (contract 1.77): at most
  1,048,576 bytes and 128 levels of nesting; the MAC over the **received bytes**; one decoding;
  `key_version >= 2`, tenant, ±300 s freshness, nonce seen-set. Use `verifyEventBytes` if you verify
  yourself; `verifyEvent(parsedBody, …)` serializes again and is deprecated.
- **Every delivery is settled and the process survives it.** A refusal or an error at any step is a
  `nack` without requeue. The handler has `timeout_ms`; a later result is discarded. An AMQP
  connection or channel that errors or closes is opened again, waiting 1 s and then up to 30 s.
- **Two canonicalization quirks, both of which are silent failures if missed.** First, a
  reactor body signs `hmac_signature` as **`null`**, where §8's own two message types omit it.
  Second — and this one is TypeScript's alone — `Date.prototype.toISOString()` always emits
  three fractional digits, while the server's `chrono` emits none on a whole second; a reply
  timestamped `…T12:00:00.000Z` is re-serialized server-side as `…T12:00:00Z` and its MAC
  fails with no other symptom. `toChronoRfc3339()` is the fix and the runtime always uses it.
  Both are pinned by server-generated vectors rather than by memory — see
  [`testdata/reactor_v2_reference_vectors.json`](testdata/reactor_v2_reference_vectors.json)
  and [`test/amqp/reactor/vectors.test.ts`](test/amqp/reactor/vectors.test.ts).
- **It declares no topology.** No `assertQueue`, no `assertExchange`, no `bindQueue` — the
  server owns all three, and the `ReactorChannel` seam this runtime is written against does
  not even offer them. A reactor that can bind is a reactor that can bind itself to
  `*.token.pre_issue` and read another tenant's issuance events.
- **It fails closed on its own errors.** A handler that throws, a body that will not parse, a
  window that has already closed: each publishes **nothing**, so the registration's
  `failure_policy` decides. Synthesizing an `allow` would override the operator's
  `fail_closed` setting from inside the library. `abstain()` is the explicit form of the same
  thing.
- **It does not filter your patch.** One forbidden key rejects the whole patch server-side;
  pruning it here would leave you believing a field was set when it was dropped. Check
  yourself with `patchFieldAllowed(spec, field)` if you want to know before you send.
- **It honours `timeout_ms`.** The handler runs inside the window the server declared, and a
  reply whose window has closed is abandoned rather than published late.
- **Shutdown drains (§18).** Pass an `AbortSignal`; aborting it cancels the consumer, lets
  every dispatch already running finish — handler, signature, publish — and only then closes
  the channel and connection. **Without a signal `reactorServe` does not return** once it has
  connected: a lost broker is reconnected, not reported by resolving.

#### Registering a reactor (§22.9)

Registration is a REST admin call, not part of this runtime:

```bash
curl -X POST https://axiam.example.com/api/v1/reactors \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"fraud-check","events":["login.post_auth"],"mode":"intercept","timeout_ms":500}'
```

The response's `id` is what `reactorId` takes, and the server declares the queue.
`timeout_ms` defaults to **500** and is refused outside `1…5000`; the chain's wall-clock
ceiling is **5000 ms** and the per-tenant in-flight cap is **64**. This SDK exposes those as
constants (`DEFAULT_REACTOR_TIMEOUT_MS`, `MAX_REACTOR_TIMEOUT_MS`,
`DEFAULT_REACTOR_MAX_IN_FLIGHT`) but ships **no typed client for the CRUD endpoints** — call
them through the REST client, and let the server validate; §22.9 explicitly warns against
re-deriving `PUT` merge semantics or the `failure_policy` re-derivation client-side.

#### Logging

The `payload`, `patch`, `reason` and `decision` are tenant business data — readable by design,
since a handler that cannot inspect the event cannot decide anything, but this runtime never
logs them at info level and yours should not either (§22.12). The signing key is
`Sensitive<Buffer>`, is never logged at any level, and never appears in an error payload.
`nonce`, `correlation_id` and `hmac_signature` are not secrets and may be logged for
correlation.

### Express middleware (`axiam-sdk/middleware`)

```typescript
import express from 'express';
import { createNodeSession } from 'axiam-sdk/grpc';
import { axiamMiddleware, type AxiamRequest } from 'axiam-sdk/middleware';

const session = createNodeSession({
  baseUrl: 'https://iam.example.com',
  tenantId: '…-uuid-…',
  expectedAudience: 'axiam:user',
});
const app = express();

app.use(axiamMiddleware(session));

app.get('/protected', (req, res) => {
  const axiamUser = (req as AxiamRequest).axiamUser;
  res.json({ userId: axiamUser?.userId, tenantId: axiamUser?.tenantId, roles: axiamUser?.roles });
});
```

### Fastify plugin (`axiam-sdk/middleware`)

```typescript
import Fastify from 'fastify';
import { createNodeSession } from 'axiam-sdk/grpc';
import { axiamPlugin, type AxiamFastifyRequest } from 'axiam-sdk/middleware';

const session = createNodeSession({
  baseUrl: 'https://iam.example.com',
  tenantId: '…-uuid-…',
  expectedAudience: 'axiam:user',
});
const app = Fastify();

app.register(axiamPlugin(session));

app.get('/protected', (request, reply) => {
  const axiamUser = (request as AxiamFastifyRequest).axiamUser;
  reply.send({ userId: axiamUser?.userId, tenantId: axiamUser?.tenantId, roles: axiamUser?.roles });
});
```

Both middleware integrations verify the session against a locally-cached JWKS (no
`cookie-parser` / `@fastify/cookie` peer dependency required), inject the authenticated
identity into the request context, and surface `AuthError` as HTTP 401 / `AuthzError` as
HTTP 403 with a standardized JSON error body (CONTRACT.md §10).

### Declarative authorization helpers (`axiam-sdk/middleware`)

CONTRACT.md §11 adds a per-endpoint authorization layer on top of the §10 guard above:
`requireAuth`, `requireAccess`, `requireRole` (Express) and their `*Hook` counterparts
(Fastify). They never extract or verify a token themselves — they read the identity
`axiamMiddleware`/`axiamPlugin` already injected (401 if absent) — and `requireAccess`
additionally needs an authz-capable client on the session (`authzClient`, satisfied by
`AxiamClient.checkAccess`):

```typescript
import express from 'express';
import { AxiamClient } from 'axiam-sdk/rest';
import { createNodeSession } from 'axiam-sdk/grpc';
import { createOidcClient } from 'axiam-sdk/node';
import {
  axiamMiddleware,
  fromParam,
  requireAccess,
  requireRole,
  requireScope,
  type AuthzVerifiableSession,
} from 'axiam-sdk/middleware';

const session = createNodeSession({
  baseUrl: 'https://iam.example.com',
  tenantId: '…-uuid-…',
  expectedAudience: 'axiam:user',
});
// The decisions are asked by a signed-in client of its own: a SERVICE ACCOUNT with a role
// granting `authz:check_as`. A client that never signed in fails every check closed.
const serviceSession = createNodeSession({ baseUrl: 'https://iam.example.com', tenantId: '…-uuid-…' });
const authzSession: AuthzVerifiableSession = {
  ...session,
  authzClient: new AxiamClient({ baseUrl: 'https://iam.example.com', tenantId: '…-uuid-…' }, serviceSession),
};
// The grant issues no refresh token: sign in again before `expiresIn` runs out, as
// examples/service-account.ts does.
await createOidcClient(serviceSession, {
  clientId: process.env.AXIAM_SA_CLIENT_ID!,
  clientSecret: process.env.AXIAM_SA_CLIENT_SECRET!,
}).loginClientCredentials({ adoptAsCredential: true });

const app = express();
app.use(axiamMiddleware(session));

// action before resource (§1); resource is a literal, `fromParam('id')`, or a `(req) => string` resolver.
app.get('/documents/:id', requireAccess(authzSession, 'read', fromParam('id')), (req, res) => {
  res.json({ documentId: req.params.id });
});

// Local-only (no server round-trip) role check — NOT a substitute for requireAccess.
// Reads ONLY the token's `roles` claim (contract 1.68): request the `roles` scope.
app.get('/admin', requireRole(session, 'admin'), (_req, res) => res.json({ ok: true }));

// OAuth2 scope check — what the client was granted, not what the user holds.
app.get('/reports', requireScope(session, 'reports:read'), (_req, res) => res.json({ ok: true }));

// Listen only now: a failed sign-in above stops the process first.
app.listen(8080);
```

**`requireRole` needs the `roles` scope (contract 1.68, §11.2 rule 11).** It reads the verified
token's `roles` claim and nothing else, and a token without one is refused `403`. The server
emits `roles` — the subject's global role names in the tenant, direct or through groups — only
when the client requested **and is registered for** the `roles` scope, so add `roles` to the
`scope` you pass to `oidcBegin`/`oidcPar`/the device and CIBA flows and to the client's
registered scopes. Until then every `requireRole` route answers `403`. The claim is a snapshot
taken when the token was minted (stale for at most one access-token lifetime); `requireAccess`
evaluates live. Before 1.4.0 `requireRole` matched OAuth2 **scopes** (N15) — a route that relied
on that should use `requireScope`. The same holds for `requireRoleHook`/`@RequireRole`, and
`requireScopeHook`/`@RequireScope` are the Fastify and NestJS scope helpers.

The Fastify equivalents are `requireAuthHook`/`requireAccessHook`/`requireRoleHook`, each
returning a plain `preHandler` function:

```typescript
import { requireAccessHook, fromParam } from 'axiam-sdk/middleware';

app.get(
  '/documents/:id',
  { preHandler: requireAccessHook(authzSession, 'read', fromParam('id')) },
  async (request) => ({ documentId: (request.params as { id: string }).id }),
);
```

Error mapping (§11.2.5, same `{ error, message }` JSON shape as §10): 401
`authentication_failed` (no authenticated identity on the request), 403
`authorization_denied` (denied by policy), 400 `invalid_request` (the resource id
couldn't be resolved — never a silent allow), 503 `authz_unavailable` on any transport
failure while calling the authz endpoint (fail closed — a network error never allows).
The check is always made for the *authenticated request's* user (`subjectId =
axiamUser.userId`), never the SDK client's own service-account identity, and the decision
is never cached.

#### NestJS (`axiam-sdk/nestjs`, optional)

An optional Tier 2 on top of the same `middleware/authzCore.ts` primitives: metadata
decorators plus an `AxiamGuard` (`CanActivate`) that reads them via `Reflector`.
`@nestjs/common`/`@nestjs/core` are optional peer dependencies, like `express`/`fastify`
above. `AxiamGuard` never extracts or verifies a token itself — mount
`axiamMiddleware`/`axiamPlugin` on the underlying HTTP adapter (Nest runs on top of
Express or Fastify) so `request.axiamUser` is already set:

```typescript
import { APP_GUARD, Reflector } from '@nestjs/core';
import { Controller, Get, Module, Param } from '@nestjs/common';
import { AXIAM_SESSION, AxiamGuard, RequireAccess, RequireRole } from 'axiam-sdk/nestjs';

@Controller('documents')
class DocumentsController {
  @RequireAccess('read', { param: 'id' })
  @Get(':id')
  getDocument(@Param('id') id: string) {
    return { documentId: id };
  }

  @RequireRole('admin')
  @Get()
  listDocuments() {
    return { message: 'admin-only listing' };
  }
}

@Module({
  controllers: [DocumentsController],
  providers: [
    { provide: AXIAM_SESSION, useValue: authzSession },
    // AxiamGuard is a plain class with no Nest decorators of its own (this SDK's
    // tsconfig does not enable experimentalDecorators) — wire it via a factory provider.
    { provide: APP_GUARD, useFactory: (r: Reflector) => new AxiamGuard(r, authzSession), inject: [Reflector] },
  ],
})
class AppModule {}
```

See `examples/nestjs-app.ts` for a complete, compiling example (including the
`axiamMiddleware` wiring `AxiamGuard` depends on).

More runnable examples (all compiling under `tsc --noEmit -p examples/tsconfig.json`) live
in `examples/` at the package root.

## OIDC / SSO relying-party helpers (`axiam-sdk/node`, CONTRACT.md §12)

Everything a backend needs to offer **"Login with AXIAM"** — authorization code + PKCE
against AXIAM's own OIDC provider — plus service-account M2M login, token
introspection/revocation, the upstream-IdP federation endpoints, and — as of **contract
1.38** — the four public "Sign in with X" entry points. Node-only: PKCE uses `node:crypto`
and ID-token validation uses `jose`, so these deliberately do not hang off the browser-safe
`AxiamClient` (a `/rest` browser bundle stays free of Node code, proven by CI). §12.2 forbids
splitting the vocabulary across two hosts, so **all thirteen** are on `OidcClient`.

```typescript
import { createNodeSession, createOidcClient, MemoryOidcStateStore } from 'axiam-sdk/node';

// One session carries the cookie jar (§4), TLS config (§6) and refresh guard (§9)
// that the OIDC client reuses rather than duplicating.
const session = createNodeSession({ baseUrl: 'https://iam.example.com', tenantId, orgId });

const oidc = createOidcClient(session, {
  clientId: 'my-web-app',
  clientSecret: process.env.AXIAM_CLIENT_SECRET, // omit for a public client
});
```

### The thirteen operations

| Operation | Wire call | Notes |
|-----------|-----------|-------|
| `oidcDiscover()` | `GET /.well-known/openid-configuration` | Cached per origin, TTL ≥ 5 min, concurrent calls share one fetch |
| `oidcBegin({ configuration, redirectUri, scope?, extraParams?, idpHint? })` | *none — pure local computation* | CSPRNG `state`/`nonce` (256-bit) + PKCE **S256** challenge; returns `{ url, state, nonce, codeVerifier }` |
| `oidcExchange({ code, codeVerifier, nonce, redirectUri, tenantId?, configuration? })` | `POST /oauth2/token?tenant_id=…` | `grant_type=authorization_code`; validates the ID token in full before returning |
| `oidcRefresh({ refreshToken, scope?, tenantId?, configuration? })` | `POST /oauth2/token?tenant_id=…` | `grant_type=refresh_token`, under the §9 single-flight guard. **Distinct from `AxiamClient.refresh()`**, which drives the cookie-session path |
| `loginClientCredentials({ scope?, tenantId?, adoptAsCredential?, configuration? })` | `POST /oauth2/token?tenant_id=…` | Service-account M2M login; no `openid` scope, no ID token. `adoptAsCredential: true` uses the token as the session's bearer credential |
| `introspect({ token, tokenTypeHint?, tenantId?, configuration? })` | `POST /oauth2/introspect?tenant_id=…` | RFC 7662; requires a `clientSecret` |
| `revoke({ token, tokenTypeHint?, tenantId?, configuration? })` | `POST /oauth2/revoke?tenant_id=…` | RFC 7009; returns `void` and is **idempotent** — a `200` for an unknown token is success. |
| `ssoStart({ federationConfigId, redirectUri, tenantId?/tenantSlug?, orgId?/orgSlug? })` | `POST /api/v1/auth/federation/oidc/start` | Upstream-IdP SSO step 1; returns `{ authorizeUrl, state, expiresInSecs }` |
| `ssoComplete({ state, code })` | `POST /api/v1/auth/federation/oidc/callback` | Step 2; the session arrives as `Set-Cookie`, so it needs the cookie-jar-backed Node session |
| `ssoProviders({ orgId?/orgSlug?, tenantId?/tenantSlug? })` | `GET /api/v1/auth/federation/providers` | Which "Sign in with X" buttons to render. Identifiers go in the **query string**, not a body. An **empty list is a success** — see below |
| `ssoStartOauth2({ federationConfigId, redirectUri, tenantId?/tenantSlug?, orgId?/orgSlug? })` | `POST /api/v1/auth/federation/oauth2/start` | Step 1 through a **plain-OAuth2** upstream (GitHub, Facebook, `generic_oauth2`). PKCE is mandatory here and is generated and held **server-side**, so the SDK computes no verifier and sends no challenge |
| `ssoCompleteOauth2({ state, code })` | `POST /api/v1/auth/federation/oauth2/callback` | Step 2 of the OAuth2 variant; same `Set-Cookie` session and same post-login sync as `ssoComplete` |
| `ssoCompleteHandoff({ code })` | `POST /api/v1/auth/federation/handoff` | Redeems the single-use `axiam_handoff` code the SAML and Apple flows deliver on the SPA's callback URL. Valid 60 s, redeemable **once**; a `401` is terminal and is **never retried** |

#### Choosing the provider, `idpHint` (contract 1.65)

A relying party that already knows which provider its user should use can send the browser
straight there. `idpHint` takes a provider's UUID, its `provider_slug` or a branded kind name
(`google`, `apple`, …) and is emitted once as `axiam_idp_hint`; there is no `kc_idp_hint`.

For a client registered `honour`, a request with `prompt=login`, `consent` or `select_account`, or with
`max_age=0`, is completed only in the browser that started it and after the interaction took place;
otherwise the callback gets `login_required`. Do not repeat it automatically, and never add
`axiam_login_hop` or `axiam_consent_hop`: those are the server's own parameters.

```ts
const request = oidc.oidcBegin({ configuration, redirectUri, idpHint: 'corp-okta' });
// under PAR the hint rides the pushed body, never the redirect:
const pushed = await oidc.oidcPar({ request, redirectUri, configuration, idpHint: 'corp-okta' });
```

When `oidcPar` is given no `idpHint`, it pushes the hint the begin URL carries; an `idpHint` given to
`oidcPar` wins.

It is validated for emptiness and 256 UTF-8 bytes only (a `ValidationError`, no URL built) and is
never trimmed, folded or looked up; an unresolvable hint is ignored by the server.

#### Native sign-in with a provider ID token (contract 1.65, §37)

A mobile or desktop app that holds the ID token Google, Apple or Facebook's native SDK produced
presents it to AXIAM's token endpoint (`grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`).
This is not token exchange. `nativeNonce()` is the pair the two parties need.

```ts
import { createNodeSession, createOidcClient, nativeNonce } from 'axiam-sdk/node';

const { raw, hashed } = nativeNonce();                  // raw: Sensitive<string>, hashed: hex SHA-256
const providerToken = await providerSdk.signIn({ nonce: hashed });   // give the provider the HASH
const tokens = await oidc.loginWithProviderIdToken(
  'corp-google',          // the provider's UUID or provider_slug, sent verbatim (not a kind name)
  providerToken,
  raw,                    // the RAW nonce, sent byte for byte
  { scopes: ['openid'] }, // none are added for you: omit them and there is no ID token
);
```

`loginWithProviderIdToken` is **never retried**: the provider's token is single-use across the
deployment, and `invalid_grant` is the server's one generic answer to every refusal of it. Recover
with a fresh provider token and a fresh `nativeNonce()`. An empty `provider`, `idToken` or `nonce`
and a slug-only client are refused locally with no request. Neither the ID token nor the raw nonce
is logged, kept or put in an error; hold the raw nonce only for the length of the attempt. The
result is the ordinary `OidcTokenSet`, returned and not adopted as the client's credential.

#### The four public login-provider operations, and their rules

**An empty provider list is a success** (§12.1 note 9). An unknown organization, a known one
with nothing configured, and a request naming no workspace at all *all* answer `200` with an
empty array. `ssoProviders` returns every one of them as an ordinary result and never
synthesises a not-found: the endpoint is deliberately shaped so it cannot be used to
enumerate organization or tenant slugs, and telling the three apart client-side would rebuild
that oracle. For the same reason `ssoProviders` is the one federation operation that does
**not** refuse client-side when no workspace resolves — it sends the request. You learn you
named the workspace wrongly at the start operations, where every failure is a uniform `401`.

**`protocol` selects which start operation to call** (§12.1 note 10) — never `providerKind`,
which is branding:

| `provider.protocol` | call |
|---|---|
| `OidcConnect` (`PROTOCOL_OIDC_CONNECT`) | `ssoStart` |
| `OAuth2` (`PROTOCOL_OAUTH2`) | `ssoStartOauth2` |
| `Saml` (`PROTOCOL_SAML`) | the SAML login endpoint — not a §12 vocabulary operation |

The server refuses a mismatch with `400` rather than accepting it silently, so a client that
assumes OIDC fails on every GitHub button. An `OAuth2` provider also issues **no ID token**:
the server authenticates by calling a configured userinfo endpoint, so there is no signature,
no `nonce` and no `aud`. A UI rendering these buttons should make that distinction visible
rather than presenting the two as equivalent.

**`FederationProvider` is modelled faithfully** — `id`, `providerKind`, `displayName`,
`protocol`, `hasBundledMark`, `inherited`, and the optional `buttonIcon` (a `data:` URL,
absent for most providers). Inheritance from the organization is resolved **server-side**
(§12.1 note 13): pass back the workspace and the `id` `ssoProviders` gave you, and compute
nothing locally. `inherited` is reported so an admin surface can show that a provider is not
the tenant's to edit.

**A `400` from a start call is a configuration refusal** (§12.1 rule 12a). On the SAML and
Apple flows the identity provider never validates the SPA `redirectUri`, so the server
confines it to its own issuer origin plus `AXIAM__AUTH__SSO_SPA_ORIGINS`. That refusal
surfaces as **`NetworkError`** — §2's `400` row, the taxonomy's configuration/programming-error
member, as distinct from the `AuthError` a `401` gets — and is not retried, because the same
origin will be refused again. Never build a `redirectUri` out of anything the identity
provider supplied.

```typescript
import { PROTOCOL_OAUTH2, PROTOCOL_OIDC_CONNECT, HANDOFF_QUERY_PARAM } from 'axiam-sdk/node';

const { providers } = await oidc.ssoProviders({ orgSlug });
// Empty is normal: render a password form, not an error.
for (const p of providers) {
  if (p.protocol === PROTOCOL_OIDC_CONNECT) {
    const { authorizeUrl } = await oidc.ssoStart({ federationConfigId: p.id, redirectUri });
  } else if (p.protocol === PROTOCOL_OAUTH2) {
    const { authorizeUrl } = await oidc.ssoStartOauth2({ federationConfigId: p.id, redirectUri });
  }
}

// SAML / Apple come back through a handoff code on your own callback route.
const code = new URL(req.url, base).searchParams.get(HANDOFF_QUERY_PARAM);
const session = await oidc.ssoCompleteHandoff({ code });  // once, never retried
```

Wire details worth knowing: the token/introspection/revocation endpoints are
**form-encoded** (not JSON) and take `tenant_id` as a **required query parameter** in **UUID**
form — a slug-only client raises `AuthError` client-side rather than sending a slug. Client
authentication is `client_secret_post` (never HTTP Basic). Endpoint URLs always come from the
discovery document, never hardcoded.

### The caller owns the login state

`oidcBegin` and `oidcExchange` store **nothing** — no `state`, `nonce` or `code_verifier` in
the SDK, in process-global state, or in any implicit cache. You keep them (typically in your
own HTTP session) and pass `nonce` + `codeVerifier` back into `oidcExchange`:

```typescript
// 1. login route
const configuration = await oidc.oidcDiscover();
const request = oidc.oidcBegin({ configuration, redirectUri, scope: 'openid profile email' });
req.session.oidc = { state: request.state, nonce: request.nonce, verifier: request.codeVerifier };
res.redirect(request.url);

// 2. callback route — check the returned `state` matches, then exchange
const tokens = await oidc.oidcExchange({
  code: String(req.query.code),
  codeVerifier: req.session.oidc.verifier,
  nonce: req.session.oidc.nonce,
  redirectUri,
});
console.log(tokens.idClaims?.sub);   // validated ID-token subject
```

`MemoryOidcStateStore` is an optional, opt-in reference store for that bookkeeping (10-minute
TTL, single-use `consume(state)` — mirroring the server's own `federation_login_state`
semantics — and, since 1.4.0, at most `OIDC_STATE_MAX_ENTRIES` (10 000) entries, the oldest
evicted first; the second constructor argument lowers it). It is single-process; use a shared store (Redis, a database) behind a load
balancer by implementing `OidcStateStore` yourself. The core operations never require one.

### Framework glue

```typescript
import { oidcLoginHandlers } from 'axiam-sdk/middleware';

const { login, callback } = oidcLoginHandlers({
  client: oidc,
  store: new MemoryOidcStateStore(),
  redirectUri: 'https://app.example.com/auth/callback',
  scope: 'openid profile email',
  // tenantId: '…-uuid-…',  // needed when `oidc` was built with a tenant slug and never signed in
  // Establishing YOUR app session is your decision — the SDK validates the login
  // and hands you the token set, the consumed entry and the request.
  onSuccess: (tokens, _entry, req) => establishMySession(req, String(tokens.idClaims?.sub)),
});

app.get('/auth/login', login);       // 302 -> AXIAM /oauth2/authorize
app.get('/auth/callback', callback); // consume state -> exchange -> validate ID token
```

Fastify gets the same flow as a plugin: `fastify.register(oidcLoginPlugin({ …, loginPath,
callbackPath }))`. Both are thin adapters over the shared `beginOidcLogin`/`completeOidcLogin`
core, so they cannot drift. Failure mapping is identical: `400` malformed callback, `401`
authentication failure (unknown/expired/replayed state, IdP error, ID-token failure, OAuth2
protocol error), `503` when AXIAM is unreachable — never a silent success.

**The tenant of the exchange (§12.8 rule 5).** The code exchange names the tenant by UUID: `tenantId` of
these options, else the UUID the client was built with, else the one an earlier login on the client
resolved. With none of them the login route answers `500 configuration_error` and does not redirect.

**Browser binding (contract 1.68, §12.8; C7).** The login route sets an
`__Host-axiam_oidc_bind` cookie (`HttpOnly; Secure; SameSite=Lax; Path=/`, ten minutes) and the
callback completes only for the browser presenting it: a callback link replayed into another
browser — login CSRF — gets the uniform `401`, the code is never exchanged and `onSuccess` never
runs. Serve both routes over HTTPS; for plain-HTTP development on `localhost`, `127.0.0.1` or
`[::1]` the cookie is `axiam_oidc_bind` without `Secure`. A custom `OidcStateStore` must persist
`bindingDigest`. Two sign-ins started at once in one browser: the later one wins. Design notes:
[`docs/login-glue-binding.md`](./docs/login-glue-binding.md).

**`returnTo` (§12.8 rule 3; C6).** The login handler reads an optional `?returnTo=` and stores it
only when it is a same-origin relative path — a single leading `/`, not `//` or `/\`, no
backslash and no control character — and checks it again before redirecting. Anything else is
dropped and the callback falls back to `successRedirect` or the JSON summary. To allow, say, your
other origins, pass `allowReturnTo: (value) => myAllowlist.has(value)`; it is consulted only for
values the default rule refuses.

### ID-token validation (always on)

Every ID token is validated before `oidcExchange` returns, per CONTRACT.md §12.4:
`alg` must be `EdDSA` or `ES384`, and the type of the key `kid` selects (`none` and everything else rejected, checked from the header
*before* any signature work); the Ed25519 signature must verify against the key selected by
`kid` from the document's `jwks_uri` (one JWKS re-fetch on an unknown `kid`, then fail);
`iss` must equal the discovery document's `issuer` by exact string comparison; `aud` must
contain the `client_id` (with `azp` required when there are multiple audiences); `exp`/`iat`/
`nbf` must hold within at most 60 s of clock skew; and the `nonce` claim must match the
`oidcBegin` nonce (constant-time). Any failure raises `AuthError` with a stable
`reason` code — `invalid_alg`, `unknown_kid`, `invalid_signature`, `invalid_issuer`,
`invalid_audience`, `token_expired`, `nonce_mismatch`, `id_token_missing` (a code exchange
answered without an `id_token`) — and **discards the entire token set**;
the access and refresh tokens from that response never reach the caller. There is no option
to disable or skip this.

```typescript
try {
  const tokens = await oidc.oidcExchange({ code, codeVerifier, nonce, redirectUri });
} catch (err) {
  if (err instanceof OAuthProtocolError) {
    console.error(err.error, err.errorDescription);   // e.g. "invalid_grant", "code expired"
  } else if (err instanceof AuthError) {
    console.error(err.reason);                        // e.g. "nonce_mismatch"
  }
}
```

`access_token`, `refresh_token`, `id_token`, `client_secret` and `code_verifier` are all
`Sensitive<T>` (CONTRACT.md §12.5) — they redact to `[SENSITIVE]` in `toString()`,
`JSON.stringify()` and `console.log`. `state` and `nonce` are not secrets and stay plain
strings.

See `examples/express-oidc-login.ts` for a complete, runnable example.

## OPAQUE (CONTRACT.md §23)

`loginOpaque` proves the password without sending it. What crosses the wire is
a blinded group element and a MAC, neither useful without the account's
registration record **and** the tenant's OPRF seed.

```ts
const result = await client.loginOpaque('alice', 'correct horse battery staple');
```

It takes the same arguments as `login` and returns the same `LoginResult`, MFA
branch included, so switching a tenant to OPAQUE needs no change to how the
result is handled.

### Falling back — and when not to

Fall back to `login()` when the tenant does not offer OPAQUE, or when this
installation cannot perform it. Both are a `NetworkError`, deliberately **not**
an `AuthError`, so neither can be mistaken for a bad password:

```ts
let result;
try {
  result = await client.loginOpaque(user, password);
} catch (err) {
  if (!(err instanceof NetworkError)) throw err;   // <- not a fallback case
  result = await client.login(user, password);
}
```

The `if` is the important line. **Any other error is a failed login**, and
retrying it over `login()` yourself would hand the plaintext to a server that
just failed to prove it holds the record.

One case is handled for you. `login/start` returns the tenant's `mode`, and when
it is `"optional"` — the mid-migration state, where accounts acquire a
registration record only as their passwords are next set — a failed exchange is
not yet a verdict on the credentials, so `loginOpaque` retries over
`POST /api/v1/auth/login` itself and returns that call's outcome (CONTRACT.md
§23.4 rule 7). Under `"required"`, and against a server too old to send `mode`
at all, it fails closed exactly as before. `mode` is **not** downgrade
protection: a hostile server that wanted the plaintext could answer `404` and
get the fallback above regardless. `required` is what closes that, server-side,
by refusing `/auth/login` for every principal in the tenant.

Under `"optional"`, one mistyped password of a user who has a record counts as **two** failed attempts
at the server: the OPAQUE exchange, then the password sign-in.

### What this buys, and what it does not

OPAQUE closes holes TLS 1.3 does not:

- a TLS-terminating reverse proxy, ingress controller, CDN or service mesh sees
  every plaintext password today; under OPAQUE it sees a blinded group element;
- an accidental request-body log, a heap dump or a crash reporter can no longer
  capture a plaintext password, because the server never has one;
- **a stolen record database is not offline-crackable on its own.** Recovering a
  password additionally requires the tenant's OPRF seed, encrypted at rest
  separately. This is the property SRP could not offer, and the main reason
  AXIAM replaced it.

It does **not** protect against a compromised AXIAM server, and in a browser it
does not protect against AXIAM serving malicious JavaScript.

### Enrolment

The server cannot build a record — it never sees the plaintext — so one has to
be sent with any request that sets a password:

```ts
const opaque = await client.opaqueEnrollment(newPassword);
// send `opaque` as the request body's `opaque` field
```

One argument, where the SRP verifier this replaces took four. There is no
`identity` — a record binds to a credential identifier the server chooses, so
enrolling against an email can no longer produce something no login can satisfy,
and a later rename cannot invalidate it — and no group or KDF, because the
server names them in its `register/start` response and this call honours what
it names.

It is `async` because that response has to be fetched: OPAQUE's envelope is
sealed under the server's oblivious PRF, so there is no offline computation that
produces a valid record. The SRP verifier needed no network at all.

### This SDK does not implement OPAQUE

CONTRACT.md §23.1 forbids it. SRP was hand-written eleven times because it is
modular arithmetic every language has; OPAQUE needs an oblivious PRF,
`hash_to_curve`, `expand_message_xmd`, an envelope construction and a
three-message AKE. `core/srp.ts` — 419 lines of it — is replaced by a loader
around `@axiam/opaque-wasm`, the WebAssembly build of the same implementation
the AXIAM server links and every other SDK binds.

### Runtime requirements

`@axiam/opaque-wasm` is an **optional peer dependency**:

```bash
npm install @axiam/opaque-wasm
```

Optional, because an installation that never touches the OPAQUE path should not
be made to carry a WebAssembly module. When it is absent, `opaqueAvailable()`
resolves to `false` and `loginOpaque` rejects with a `NetworkError` — reporting
rather than throwing at login time is what §23.1 asks of an SDK whose native
artifact did not load, and it is why the fallback above works unchanged.

```ts
if (!(await client.opaqueAvailable())) {
  // use login() — this installation cannot do OPAQUE
}
```

In Node the SDK reads the `.wasm` file from the installed package, so nothing is fetched. In a
browser the package fetches it from beside its own script. Bun and Deno are treated as a browser is,
because they fetch `file:` URLs themselves; that is not tested. Up to 1.7.1 `opaqueAvailable()` was
`false` in Node even with the package installed.

When the package is installed and still does not load, `opaqueAvailable()` is `false` as well, and
the `OpaqueUnavailableError` of `loginOpaque` has the reason in `cause`. Without the package `cause`
is `undefined`.

It is imported lazily and memoized, so a consumer who never calls OPAQUE does
not pay the wasm payload at module-load time, and two concurrent logins do not
instantiate it twice.

### Cost

`loginOpaque` runs the tenant's key-stretching function: Argon2id at 19 MiB and
t=2 by default, tens to hundreds of milliseconds of synchronous work. That cost
is the point — it is what makes a stolen record expensive to attack even by
someone holding the OPRF seed. In a browser, consider a Web Worker.

## WebAuthn and passkeys (CONTRACT.md §24)

A passkey ceremony is **two exchanges stacked**: one with an *authenticator*,
which needs a platform API, and one with *AXIAM*, which is four ordinary JSON
round trips. This SDK splits along that seam, and where you import from tells
you which half you get.

| | Where | Runs in |
|---|---|---|
| The eight relying-party operations | `AxiamClient`, from `axiam-sdk` / `axiam-sdk/rest` | **Browser and Node** |
| The ceremony (`navigator.credentials`) | `axiam-sdk/browser` | Browser only |

Six of the eight enrol or authenticate an existing account and are covered
below. The other two, `webauthnSetupRegisterStart`/`webauthnSetupRegisterFinish`
(contract 1.45), enrol a passkey as an account's **first** factor during forced
login setup and take no session at all — see
["A passkey or security key as the first factor"](#a-passkey-or-security-key-as-the-first-factor-contract-145)
in the account-lifecycle section, next to their TOTP twin.

The Node half is not a consolation prize. A service completing a ceremony that
ran on a handset — an Android app, an iOS app, a hardware client — is the
relying party, exactly as a browser is, and it never touches
`navigator.credentials`.

### The browser: three calls

```ts
import { AxiamClient } from 'axiam-sdk/rest';
import {
  isWebauthnSupported,
  webauthnRegister,
  webauthnLogin,
  webauthnDiscoverableLogin,
  classifyWebauthnError,
  webauthnErrorMessage,
} from 'axiam-sdk/browser';

const client = new AxiamClient({ baseUrl, orgSlug: 'globex', tenantSlug: 'acme' });

// Enrol, for a user who is already signed in.
if (isWebauthnSupported()) {
  await webauthnRegister(client, 'Alice’s laptop', 'platform');
}

// Passkey as a SECOND factor, continuing a password login.
const result = await client.login(email, password);
if (result.status === 'mfa_required' && result.availableMethods.includes('webauthn')) {
  await webauthnLogin(client, result.mfaToken);   // client is authenticated after this
}

// Passkey with NO username at all.
await webauthnDiscoverableLogin(client);
```

`isWebauthnSupported()` is a query, not a try/catch: hide the button rather than
offer one that throws. Ceremony failures classify into five outcomes, and
`already_registered` is the one worth separating — it means the authenticator
already holds a credential for this account and refused to mint a second, so the
remedy is a different device rather than another attempt:

```ts
try {
  await webauthnRegister(client, name, kind);
} catch (err) {
  const failure = classifyWebauthnError(err);   // 'cancelled' | 'already_registered' | …
  showBanner(webauthnErrorMessage(failure));
}
```

`cancelled` covers **both** an explicit refusal and a silent timeout. The
WebAuthn spec deliberately refuses to distinguish them, because telling a website
which one happened leaks whether an authenticator was present — so the copy for
it does not accuse anyone of cancelling, and you should not try to recover the
distinction by timing the call.

Passkey autofill (conditional mediation) is a flag, and everything about it
degrades quietly:

```ts
if (await isConditionalMediationAvailable()) {
  const abort = new AbortController();
  void webauthnDiscoverableLogin(client, undefined, { conditional: true, signal: abort.signal })
    .catch(() => {/* abandoned, not failed */});
}
```

That promise may never settle — the user simply may not pick a passkey — so
abandon it on navigation and never show an error for a prompt nobody engaged
with.

### Anywhere else: the JSON bridge

Every platform authenticator API speaks the same WebAuthn **JSON form** — Android's
Credential Manager takes `requestJson` and returns `registrationResponseJson`;
browsers use `parseCreationOptionsFromJSON()` and `credential.toJSON()`. So the
SDK hands you the challenge as that JSON and takes the platform's answer back as
that JSON, from any runtime:

```ts
import { webauthnRequestJson } from 'axiam-sdk/rest';

const { challenge, stateToken } = await client.webauthnDiscoverableStart();
const requestJson = webauthnRequestJson(challenge);   // → give this to the platform

// …the platform runs the ceremony and hands back a JSON string…
await client.webauthnDiscoverableFinish(stateToken, responseJson);
```

Nothing is destructured on the way through, which matters: the response is the
input to a signature check over bytes this SDK did not produce, and re-encoding
base64url "to be safe" is the most common way to break a ceremony that was
otherwise correct.

### What the SDK does not do, on purpose

**It never adjusts an option.** The server generates the challenge and chooses
`residentKey`, `userVerification`, the attestation conveyance, the exclusion list
and the timeout; this SDK passes all of it to the authenticator unchanged and
posts the answer back unchanged. Not because those fields are hard — because they
are not, and that is the hazard: relaxing `userVerification` to `"preferred"`
because a CI authenticator kept prompting weakens a ceremony the server believes
it configured, and the server cannot detect it, since an assertion produced under
weaker options is a valid assertion.

The single exception is the `authenticatorAttachment` hint, and only when you
pass one. It selects which authenticator the user is prompted for; without it, a
user reaching for a security key gets asked for Touch ID.

**It never emulates an authenticator.** A "credential" held in process memory is
not a second factor. Where no platform API is reachable, the JSON bridge is the
answer and it is a complete one.

**There is no user private key anywhere in this API.** The private half never
leaves the authenticator — that is the property the whole mechanism rests on.

### Two error rows that are not the generic mapping

- A **`403` on `webauthnRegisterFinish`** is the tenant's attestation policy
  refusing *this authenticator* — an AAGUID that is not allow-listed, a missing
  FIDO certification, a revoked status — not a permission problem with the user.
  The server's message is surfaced verbatim, because it is the only way the person
  holding the key learns that a different one would work.
- A **`503` on `webauthnRegisterStart`** means the attestation policy requires
  attestation and the FIDO metadata service has no usable snapshot. It is a server
  configuration state, not a transient failure, and it is deliberately **not**
  retried: retrying changes nothing and delays a message an operator needs.

## Account lifecycle and MFA enrolment (CONTRACT.md §25)

§1 locks the *middle* of an account's life — `login`, `verifyMfa`, `refresh`,
`logout` all assume an account that already exists, is verified, and already has
its second factor. These nine operations are how it gets there.

```ts
// Voluntary TOTP enrolment, by a signed-in user. Two calls, deliberately: the
// human step in the middle is not something a helper can wait for, and one that
// returned after mfaEnroll would report MFA as enabled when it is not.
const enrolment = await client.mfaEnroll();
renderQr(enrolment.totpUri.expose());
await client.mfaConfirm(codeTypedByUser);       // → true once the factor is live
```

`secretBase32` and `totpUri` are both `Sensitive`, and the URI is the one that
matters: it *is* `otpauth://…?secret=…`, so it contains the secret it sits next
to. Wrapping only the secret would have wrapped nothing — the URI is the field
that actually reaches a log, because it is the field you hand to a QR renderer.

### `login()` has a third outcome

**This is a breaking change** (contract 1.28). The server has always been able to
answer `POST /api/v1/auth/login` with `403 mfa_setup_required` and a setup token,
meaning "this tenant requires MFA, this account has none, here is how to finish".
It used to reach you as an `AuthzError` — which told you that you lacked
permission to log in, when what the server said was recoverable and came with the
means to recover.

```ts
switch (result.status) {
  case 'authenticated':
    break;
  case 'mfa_required':
    await client.verifyMfa(result.mfaToken, code);
    break;
  case 'mfa_setup_required': {                    // ← new
    const enrolment = await client.mfaSetupEnroll(result.setupToken);
    renderQr(enrolment.totpUri.expose());
    await client.mfaSetupConfirm(result.setupToken, codeTypedByUser);
    break;                                        // this completes the login
  }
}
```

If you match `LoginResult` exhaustively, this is the edit you need. A genuine
authorization refusal is still an `AuthzError`: the SDK matches on the body's own
discriminant, not on the `403` alone.

### A passkey or security key as the first factor (contract 1.45)

`mfaSetupEnroll`/`mfaSetupConfirm` above are the TOTP path through
`mfa_setup_required`. `webauthnSetupRegisterStart`/`webauthnSetupRegisterFinish`
are the WebAuthn twin, for a user who would rather enrol a passkey or security
key as their first factor:

```ts
case 'mfa_setup_required': {
  const { challenge, stateToken } = await client.webauthnSetupRegisterStart(result.setupToken);
  const credential = await createTheAuthenticatorResponse(challenge); // e.g. axiam-sdk/browser
  await client.webauthnSetupRegisterFinish(
    result.setupToken,
    stateToken,
    'Alice’s security key',
    credential,
  );
  break; // this completes the login, exactly as mfaSetupConfirm does
}
```

In the browser, `webauthnSetupRegister(client, result.setupToken, name)` from
`axiam-sdk/browser` (§24.6b) runs all three steps, mirroring `webauthnRegister`.

**They take no session, and never will.** The setup token in the body is the
only credential either endpoint accepts — unlike `webauthnRegisterStart`/
`webauthnRegisterFinish`, which enrol a passkey for an *already signed-in*
user and require one. Calling them on a client that happens to be
authenticated elsewhere does not attach that session: a setup token adds an
account's first factor, never a second, and the SDK never lets the two
credentials mix. `webauthnSetupRegisterFinish` adopts the resulting session
exactly as `mfaSetupConfirm` does, because it *is* the same completed login.

### Email verification and password reset

```ts
await client.verifyEmail(tokenFromLink, tenantId);
await client.resendVerification(email, tenantId);   // anonymous caller
await client.resendOwnVerification();               // signed-in caller

await client.requestPasswordReset({ email });
```

**There are two resends, and picking the wrong one is silent.** Use the second
whenever you have a session.

`resendVerification` takes an address from an *unauthenticated* caller, so it
resolves whatever happens — unknown address, already verified, over the daily
limit. That constancy is the point: anything else is an oracle for which
addresses have accounts.

`resendOwnVerification` is for a caller signed in to the account it is asking
about. It takes **no address at all** (the server reads it off your own record,
and a parameter would let a session mail an arbitrary one) and it says what
happened:

```ts
try {
  await client.resendOwnVerification();            // minted and enqueued
} catch (e) {
  if (e instanceof ConflictError) { /* already verified, or not eligible */ }
  else if (e instanceof NetworkError) { /* 429 — daily limit */ }
  else throw e;
}
```

A profile page that called the *first* one reports success while doing nothing,
which is the bug this pair exists to separate. This SDK does not fall back from
the second to the first on either failure — that would turn both back into a
resolved promise with an extra round-trip. And resolving means *enqueued*:
delivery is asynchronous and can still fail at the provider.

### Organization-level principals (§5.2)

An authenticated `LoginResult` also says whether the account is an
**organization-level** principal — one whose record lives in its organization's
reserved tenant, so its global grants apply in every tenant of that organization:

```ts
if (result.status === 'authenticated' && result.user.organizationLevel) {
  // Acts on any tenant of its organization by sending a different
  // `X-Tenant-ID` on the next request. No re-login: it already is a
  // principal of every tenant there.
}
```

Check it *before* offering a tenant switch. An ordinary tenant principal is a
principal of exactly one tenant, and changing the header for one of those
produces a `403` — so a UI that offers the switch to everyone has turned a
distinction the server made into a failure the user discovers. `false` against a
server older than contract 1.31, which is the safe reading of absent.

#### Acting on another tenant (§5.2 rule 1, contract 1.51)

An organization-level principal switches which tenant it acts on with
`client.actingTenant(tenantId)` — no re-login, since it already is a principal
of every tenant in its organization:

```ts
const acting = client.actingTenant('99999999-9999-4999-8999-999999999999');
await acting.management.groups.list();   // carries X-Axiam-Tenant
await client.management.groups.list();   // unaffected — the original handle
```

`actingTenant()` returns a **new handle** over the same session (§9's refresh
guard, §17's decision memo, the cookie jar all stay shared); `client` itself is
unchanged. That is what lets a provisioning task hold one login result while
acting on several tenants concurrently, without two calls racing to rewrite one
shared header. `client.clearActingTenant()` returns a handle that sends none —
the inverse. The same option is available at construction,
`new AxiamClient({ ..., actingTenantId })`, for a client built to act on another
tenant from the start; the construction-time form cannot gate on
`organizationLevel` (it precedes the login that would reveal it), so `403` from
the server is the answer there.

`tenantId` must be a UUID — checked client-side, with no wire call, because the
server silently ignores a value that fails to parse and answers for the
caller's own tenant. Once a login result is held, `actingTenant()` also refuses
client-side (`AuthzError`, zero wire calls) for a non-organization-level
principal, and for a tenant outside `reachableTenantIds` when the login
response narrowed it (§5.2.3) — compared as UUIDs (case- and
formatting-insensitive), never as raw strings, so an upper-case `tenantId`
still matches a `reachableTenantIds` entry the server reported in its own
lower-case canonical form. A login result is held after `login`,
`verifyMfa`, OPAQUE login and the MFA and WebAuthn setup completions, whose
responses carry the user object. A WebAuthn authentication, any SSO/federation
completion (`ssoComplete`, `ssoCompleteOauth2`, `ssoCompleteHandoff`) or the
device login resets it, so the header is sent and the server decides.

`client.logout()` does **not** clear an acting tenant a handle was built with —
the handle's `#actingTenantId` is untouched, so a handle returned by
`client.actingTenant(id)` still sends `X-Axiam-Tenant: id` on any call made
through it after `logout()`, and the server's session-based rejection (no
session, no wire call — §27.4 rule 1) is what stops the request, not this
header. Only `clearActingTenant()` (or building a fresh handle) removes it.

**REST-only.** The gRPC interceptor reads no acting-tenant metadata — a gRPC
call through any handle still acts on the token's own tenant. `X-Tenant-ID` and
a management route's `{tenant_id}` path default (§27.4 rule 3) are unaffected
either way; the acting tenant is a different mechanism from both.

#### Signing one in (§5.2.1)

The reserved tenant has a fixed slug, `organization`, the same in every
deployment — so signing in as an organization-level principal needs no new
surface, only the ordinary constructor:

```ts
const client = new AxiamClient({
  baseUrl: 'https://iam.example.com',
  tenantSlug: 'organization',
  orgSlug: 'globex',
});
await client.login('root@example.com', password);
```

Prefer that form. The server also reads a login body that names *no* tenant as
"the organization's own scope", but §5 rule 2 still requires a tenant on the
`X-Tenant-ID` header of every request after the login, so the client needs one
either way.

What §5.2.1 forbids is the third possibility: an empty-string slug. No row can
carry one, so `tenant_slug: ""` resolves nothing — and on
`/auth/opaque/login/start` it fails on the workspace *before* the tenant's
OPAQUE mode is read, so the `404` that means "OPAQUE is not offered here" never
arrives and the caller has no fallback to take. This SDK cannot emit one:
`tenantSlug: ''` fails §5's tenant requirement at construction, and
`buildLoginBody` omits an identifier it was not given rather than sending it
blank.

`requestPasswordReset` resolves **whether or not the address exists**, and this
SDK exposes no way to tell the difference. That is not an omission to improve on:
any signal distinguishing them — including one inferred from timing — turns the
endpoint into the account enumeration oracle its uniform response exists to
prevent.

Setting the new password takes one extra call on any tenant that might have
OPAQUE enabled (§23), because the client has to build a registration record and
cannot know the parameters before it has a token to ask with:

```ts
const context = await client.passwordResetContext(token);
await client.confirmPasswordReset({
  token,
  newPassword,
  tenantId,
  ...(context.opaque ? { opaque: await client.opaqueEnrollment(newPassword) } : {}),
});
```

The context discloses no identity — an unauthenticated endpoint that confirmed
which account a token belongs to would be an oracle worth not having — and a
`404` covers unknown, expired and already-consumed without distinguishing them.

## Device authorization grant (`axiam-sdk/node`, CONTRACT.md §14)

RFC 8628 — signing in a device that cannot show a browser: a TV, a CLI, a headless
commissioning tool.

```ts
const tokens = await oidc.deviceLogin({
  onUserCode: (auth) => {
    // Called BEFORE the first poll. Display it however the device can —
    // screen, QR code, e-ink panel. The SDK never prints it for you.
    console.log(`visit ${auth.verificationUri} and enter ${auth.userCode}`);
  },
});
```

`deviceAuthorize` and `devicePoll` are also public, for an application driving its own
loop. The polling rules are where implementations go wrong, so they are worth stating:

- **`slow_down` raises the interval permanently.** An SDK that backs off for one round and
  returns to the original interval will be told to slow down again, forever.
- **`access_denied` and `expired_token` stay distinct.** A human said no, versus nobody
  answered — the only information the device can act on.
- **Polling stops at `expires_in`**, even if the server has not yet said `expired_token`.
- **A `5xx` mid-poll is not terminal.** A server restart must not lose a grant the user has
  already approved.

`deviceCode` is `Sensitive`; `userCode` deliberately is not — it exists to be read aloud,
and wrapping it would defeat the one thing it is for.

Per §14.3 rule 4, `deviceLogin` **returns** the token set rather than adopting it. See
[`examples/device-login.ts`](examples/device-login.ts).

## Token exchange (`axiam-sdk/node`, CONTRACT.md §15)

RFC 8693 — a service holding a user's token exchanging it for a *narrower* one before
calling the next service.

```ts
// Delegation: the actor token is THIS client's own client_credentials token (§15.2 rule 9).
const actor = await oidc.loginClientCredentials();

const exchanged = await oidc.tokenExchange({
  subjectToken: new Sensitive(userToken),
  subjectTokenType: ACCESS_TOKEN_TYPE, // required (§15.1), no default
  actorToken: actor.accessToken, // omit it and you ask for impersonation instead
  scopes: ['orders:read'],
  audience: 'orders-service',
});
```

Most of what this method does is refuse to be helpful, and each refusal is deliberate:

- **No default `actorToken`.** Omitting it asks for *impersonation*; the SDK will not
  quietly substitute the client's own session token and turn that into a delegation.
- **The actor token must have been issued to the exchanging client** (contract 1.60,
  §15.2 rule 9). The usual actor is the exchanging client's own `client_credentials` token
  (`loginClientCredentials()` above): its `sub` — and so the issued token's `act.sub` — is
  the client's `client_id`. One issued to another client, a console sign-in or a service
  account is answered `400 invalid_request` (`actor_token was not issued to the exchanging
  client`), which the SDK surfaces unchanged: no retry, no dropping the actor token to
  impersonate instead, no substituting a token of its own. You obtain and pass the actor
  token; the SDK supplies none.
- **No auto-narrowing after `invalid_scope`.** The server refuses rather than silently
  narrowing precisely so the caller finds out here.
- **`clientIp` is a statement, not evidence** (§15.2 rule 11). Optional: the end user's address as your
  backend saw it, one IPv4 or IPv6 address without a port. The server records it, marked as unverified,
  in its audit and reactor events; no decision uses it. The SDK sends it as given and never takes it from
  a request header by itself. A malformed one is `invalid_request`. AXIAM before 1.8.0 ignores it.
- **No refresh token, ever** — `ExchangedToken` has no such field, so there is nothing to
  synthesise. Re-run the exchange.
- **No adoption.** The issued token is handed onward in one call; adopting it would
  silently re-privilege every later call this client makes. A MUST NOT, where
  `loginClientCredentials` adoption is a MAY.

See [`examples/token-exchange.ts`](examples/token-exchange.ts).

### External-IdP subject tokens (CONTRACT.md §15.7)

The same method exchanges a token minted by a **trusted external IdP** — a partner's
Entra, Okta or Keycloak — for an AXIAM token scoped to what the resolved AXIAM user may
actually do. There is no separate operation:

```ts
const exchanged = await oidc.tokenExchange({
  subjectToken: new Sensitive(partnerToken),
  subjectTokenType: JWT_TOKEN_TYPE, // named, never guessed
  scopes: ['read:orders'],
  audience: 'https://orders.internal',
});
```

- **`subjectTokenType` is yours to state, and is required** (§15.1). The SDK never decodes
  the subject token to pick it, and never overrides what you named. There is no default —
  omitting it does not compile, because a default would be the SDK choosing for you.
- **No actor token.** Delegation across a trust boundary is unsupported in v1; sending one
  is `invalid_request`, which the SDK will not work around by dropping it and re-sending.
- **One refusal is distinguishable.** `invalid_grant` whose description is `the subject
  token's issuer is not configured for token exchange` means *fix the AXIAM trust
  configuration*. Every other `invalid_grant` means *fix your token*, and is deliberately
  generic.
- **Forward the result as-is.** It carries an `ext_exchange` claim naming the partner
  issuer; never strip it, and never read it as an authorization input. It also cannot be
  exchanged again — exchanges do not compose.

See [`examples/external-token-exchange.ts`](examples/external-token-exchange.ts) and the
operator guide, `docs/api/federated-token-exchange.md`.

## Pushed authorization requests (`axiam-sdk/node`, CONTRACT.md §26)

PAR (RFC 9126) moves the authorization request off the browser. Instead of
putting `scope`, `redirect_uri`, `state` and the PKCE challenge into a URL the
user agent carries, the client POSTs them straight to AXIAM over an
authenticated back channel and puts an opaque `request_uri` in the redirect.
What travels through the browser is then a random string that cannot be edited
into meaning something else.

Required for a FAPI 2.0 client: `profile: "fapi2"` refuses a registration that
does not set `require_par`, so such a client cannot authorize any other way.

```ts
const configuration = await oidc.oidcDiscover();
const request = oidc.oidcBegin({ configuration, redirectUri, scope: 'openid profile' });

const pushed = await oidc.oidcPar({ request, redirectUri, scope: 'openid profile', configuration });

redirect(pushed.authorizationUrl);
// …on the callback, unchanged by PAR:
const tokens = await oidc.oidcExchange({
  code, redirectUri, nonce: pushed.nonce, codeVerifier: pushed.codeVerifier,
});
```

`oidcBegin` still does the computing — there is no second generator for `state`,
`nonce` and PKCE — and `pushed.codeVerifier` is the one it produced, so there is
exactly one value to keep.

Three things about this that are easy to get wrong:

1. **The endpoint answers `201`, not `200`.** RFC 9126 §2.2 specifies Created,
   and a success predicate written `status === 200` treats every successful push
   as a failure.
2. **The authorization URL carries exactly `client_id` and `request_uri`.** The
   server *refuses* a request that mixes a `request_uri` with inline
   authorization parameters rather than merging them, and re-adding them "for
   compatibility" restores the parameter-confusion attack the refusal prevents:
   an attacker supplies the inline value they want and lets the pushed copy
   satisfy whichever check reads the other one.
3. **`request_uri` is single-use and short-lived.** There is nothing to retry
   with it — the safe recovery is a fresh push, which costs one round trip and
   cannot double-consume anything. `oidcPar` is correspondingly never retried on
   a `5xx` or a transport failure: it is a POST that creates server state.

`invalid_client` on a push has three usual causes: a wrong secret, a secret sent
by a client registered for `tls_client_auth` / `private_key_jwt` /
`self_signed_tls_client_auth` (which is refused, not ignored), or a client
certificate the transport did not present.

### `dpop_jkt` (RFC 9449 §10.1, contract 1.42)

`oidcPar` accepts an optional `dpopJkt`, pushed as `dpop_jkt` **only when you set
it** and omitted entirely otherwise:

```ts
const pushed = await oidc.oidcPar({
  request, redirectUri, configuration,
  dpopJkt: jwkThumbprintS256(myDpopPublicJwk),   // exported from axiam-sdk/node
});
```

Without it the authorization code is bound to a DPoP key only at the token
request, so an attacker who steals the code can redeem it with a key of their
own. RFC 9449 §10 binds the code to the key at authorization time instead —
which is the point of pushing the request over the back channel in the first
place.

**You supply the value; the SDK does not derive it.** This SDK implements the
resource-server half of DPoP (§21.7.2 proof *verification*) and ships no proof
generator, so it holds no DPoP key whose thumbprint it could take.
`jwkThumbprintS256` is exported for the client that does, and produces exactly
the RFC 7638 value this parameter wants.

**`request_uri` is not on this surface and will not be added.** RFC 9126 §2.1
makes it the one authorization parameter a client MUST NOT push; `openapi.json`
models it on the request schema so the *server* can refuse it. A client able to
send one is a client able to chain one pushed request into another.

## Logout — RP-initiated and back-channel (`axiam-sdk/node`, CONTRACT.md §12.7)

`logoutUrl` builds the redirect; `verifyLogoutToken` validates a token the OP **pushed** to
your back-channel endpoint.

```ts
const url = await oidc.logoutUrl({ idToken });

// …and at your registered backchannel_logout_uri:
const verified = await oidc.verifyLogoutToken(logoutToken);
if (verified.sid) {
  endSession(verified.sid); // that session ONLY
}
```

Without a valid `id_token_hint` for the browser's current session, AXIAM (1.9.0) asks
the person "Do you want to sign out?". They may stay signed in, so your
`post_logout_redirect_uri` is not certain to be called.

The verifier is where the security weight sits — the input arrives unsolicited and
instructs you to terminate a session. It checks the signature (same JWKS path, same
`kid`-required discipline as §12.4), `iss`, `aud`, that `events` carries the
back-channel-logout key (**the only thing separating a logout token from an ID token**),
that `nonce` is *absent* (its presence is how an ID token gets replayed as one), that
something is named, and freshness.

It returns `sid`/`sub`/`jti` rather than a bare boolean: you have to know *which* session to
end. **Dedup on `jti` yourself** — delivery is at-least-once, so a valid token legitimately
arrives twice; the SDK has no durable store and an in-memory guard would silently drop a
real second logout after a restart.

See [`examples/logout.ts`](examples/logout.ts).

## UMA 2.0 — Protection API and ticket grant (CONTRACT.md §20)

The resource-server side of User-Managed Access: register what you guard, ask the
authorization server what a caller would need, and redeem the resulting ticket.

The two runnable halves are [`examples/uma-resource-server.ts`](examples/uma-resource-server.ts)
and [`examples/uma-client.ts`](examples/uma-client.ts) — run the first, then the second
against it.

### Making a denial actionable (`axiam-sdk/middleware`)

```ts
import { requireAccess, type UmaChallenger } from 'axiam-sdk/middleware';

const challenger: UmaChallenger = {
  realm: 'invoices',
  asUri: (await oidc.oidcDiscover()).issuer,
  pat, // a client-credentials token carrying `uma_protection` (§20.2 rule 1)
  mint: (token, permissions) => oidc.umaRequestTicket(token, [...permissions]),
};

app.get(
  '/invoices/:id',
  requireAccess(session, 'invoices:read', fromParam('id'), { umaChallenge: challenger }),
  handler,
);
```

Without `umaChallenge` this is an ordinary §11 guard and a denial is a bare 403. With it, the
guard mints a permission ticket for the action it just refused and returns
`WWW-Authenticate: UMA realm=…, as_uri=…, ticket=…` alongside the 403 — so a UMA-aware client
knows where to obtain authority instead of only being told no. The body is unchanged, so a
client that does not speak UMA sees exactly the 403 it saw before. Both `requireAccess`
(Express) and `requireAccessHook` (Fastify) take the option.

**It is opt-in, and that is a design decision rather than an oversight.** Emitting a
challenge means *minting a credential*: a wire call to the Protection API and a live ticket,
produced on a path the caller did not explicitly request. A guard that did that on every
denial by default would turn each unauthorized request into a Protection API call — a
denial-of-service amplifier pointed at your own authorization server.

**Failure is not escalation.** If minting fails — expired PAT, Protection API down, a scope
the resource never declared — the denial still surfaces as a plain 403 with no challenge. A
caller who was going to be refused is refused either way; letting an outage turn a deny into
a 500 would give it a second consequence, and letting it turn into an allow would be a
security bug.

**The guard in front of it must accept the RPT it sends callers to fetch.** Build the session
with `expectedAudience: 'axiam:user'` and `acceptPermissionTokens: true`; without the latter the
retry with the RPT is a `401`.

### Consuming the challenge (`axiam-sdk/node`)

```ts
import { umaParseChallenge } from 'axiam-sdk/node';

const challenge = umaParseChallenge(response.headers.get('www-authenticate') ?? '');
if (challenge?.ticket) {
  // Deciding whether to trust challenge.asUri is YOUR call — parsing performed no
  // exchange, deliberately (§20.3): that host was chosen by the server you just
  // failed against.
  const rpt = await oidc.umaExchangeTicket({ ticket: challenge.ticket, claimToken: userToken });
}
```

The rest of the surface — `umaRegisterResource`, the other four `rreg` operations,
`umaRequestTicket`, `umaExchangeTicket` — plus the rules they enforce (a ticket is never
retried, the RPT is never adopted, an update replaces the scope list rather than merging it)
is documented on the generated API docs for `axiam-sdk/node`.

## Webhook signature verification (`axiam-sdk/node`, CONTRACT.md §13)

AXIAM signs every webhook delivery:

```
X-Axiam-Signature: t=<unix_seconds>,v1=<hex>,v2=<hex>
v1 = HMAC-SHA256(secret, "<t>.<raw_body>")
v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")
```

`v2` covers the delivery id and the event type; `v1` covers neither. After a secret change the
server signs with the new and the previous secret until the grace window ends, so a version may
occur twice. `verifyWebhook` checks the signature in constant time with a two-sided freshness window.

Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers. When your server is AXIAM 1.8.0 or later,
switch on `requireV2`: without it, somebody who captured a delivery can strip the new signature and
replay the body for up to five minutes under another delivery id.

A `v1` or `v2` value that is not hex of its length does not match, but it is present: with both headers
given, a delivery whose only `v2` is malformed is refused even beside a good `v1`.

```typescript
import { verifyWebhook, WebhookVerifyError, Sensitive } from 'axiam-sdk/node';

const secret = new Sensitive(process.env.AXIAM_WEBHOOK_SECRET!);

try {
  const { event, deliveryId, signatureVersion } = verifyWebhook(
    secret,
    req.header('X-Axiam-Signature')!,
    req.rawBody,
    {
      deliveryId: req.header('X-Axiam-Delivery'),
      eventType: req.header('X-Axiam-Event'),
      requireV2: true, // AXIAM 1.8.0 or later
    },
  );

  // Deduplicate on (this webhook, deliveryId), from a v2 result only.
  const key = signatureVersion === 'v2' ? `orders-webhook:${deliveryId}` : undefined;
  if (key) {
    // Claim the key in one atomic step (SET key NX EX 60): of two copies, one does the work.
    // The lease is shorter than the retry time that remains.
    const claim = await seen.claim(key, { leaseSeconds: 60 }); // 'claimed' | 'in-progress' | 'done'
    if (claim === 'done') return res.status(204).end();
    if (claim === 'in-progress') return res.status(503).end(); // AXIAM sends it again
  }
  try {
    await handle(event);
  } catch (err) {
    if (key) await seen.release(key); // let the retry do the work
    throw err;
  }
  if (key) await seen.complete(key, { ttlHours: 24 }); // only after the work succeeded
  res.status(204).end();
} catch (err) {
  if (!(err instanceof WebhookVerifyError)) throw err; // your own failure: answer 500 and log it
  res.status(400).end();     // err.reason is a stable code; err.message never
                             // contains the secret or the expected signature
}
```

**Deduplication.** The SDK ships no store. The key is the webhook plus `deliveryId`, only from a
result verified with `v2`; keep it at least as long as the webhook retries and never less than
24 hours. A key that is done is answered `2xx`. One that is in progress is answered `503`, so that
AXIAM sends the delivery again: a `2xx` there loses the event if the first copy fails. A new one is
claimed atomically before the work (set if absent, with a short lease), extended to 24 hours after the
work succeeded, and released after a failure: a check followed later by a mark lets two copies that
arrive together both do the work. The lease is longer than the work takes and **shorter than the retry
time that remains**, or a crash during the work loses the event: AXIAM retries at most
`retry_policy.max_retries` times (default 5, may be 0). Never key on the signature, `t` or the body.
With a `v1` result there is no safe key. Give each webhook its own secret.

**After `v1`, `event` is `undefined` for AXIAM's user events:** their body has no `event` member. Do
not read the `X-Axiam-Event` header in its place, `v1` does not cover it. Upgrade the server first.

An empty secret rejects every delivery (anyone can compute an HMAC with an empty key), and a
`tolerance` that is not finite is a `ValidationError`.

**The raw body is load-bearing.** `verifyWebhook` MUST receive the *exact* bytes AXIAM sent —
`Buffer`, `Uint8Array`, or the identical raw string — never a `JSON.stringify` of the parsed
body. Re-serializing changes key order/whitespace and silently breaks the MAC; this is the
single most common integration mistake. Most JSON body-parsing middleware discards the raw
bytes by default, so capture them explicitly on the webhook route. With Express,
`express.json()` alone does **not** keep them — use its `verify` callback, or mount
`express.raw({ type: 'application/json' })` on that one route instead:

```typescript
import express from 'express';

app.post(
  '/webhooks/axiam',
  express.json({
    verify: (req, _res, buf) => {
      (req as express.Request & { rawBody: Buffer }).rawBody = buf;
    },
  }),
  (req, res) => {
    const { rawBody } = req as express.Request & { rawBody: Buffer };
    const event = verifyWebhook(secret, req.header('X-Axiam-Signature')!, rawBody, {
      deliveryId: req.header('X-Axiam-Delivery'),
      eventType: req.header('X-Axiam-Event'),
      requireV2: true, // AXIAM 1.8.0 or later
    });
    // ...
  },
);
```

The freshness window defaults to 300 s and is two-sided — a future-dated `t=` is rejected just
like a stale one — and accepts a `tolerance` override plus a `now` injection seam for tests. A
failure always raises the typed `WebhookVerifyError` (never a generic exception whose message
could leak the expected signature).

## MCP resource-server helpers (`axiam-sdk/middleware`, CONTRACT.md §28)

The resource-server half of the Model Context Protocol authorization handshake: publish the
RFC 9728 document that tells an MCP client which authorization server guards this resource,
and put the RFC 6750 `WWW-Authenticate` challenge on the 401 that starts its discovery.

**AXIAM is the authorization server and implements none of this.** Your MCP server is the
resource server, and this is its side. Nothing here talks to AXIAM, performs any network I/O
or touches the SDK client's own session — all three operations are pure local computation,
like `oidcBegin` and `umaParseChallenge`. The *client* half — parsing a challenge, fetching
a document, deciding whether to trust the authorization server it names — is deliberately
not in the SDK: a helper that read a 401 and acted on it would send a credential to whatever
host the 401 asked it to.

**It is opt-in and off by default.** With `resourceMetadataUrl` unset, every guard behaves
byte-for-byte as it did before §28 existed: no header on any response, no status changed, no
body changed.

### The whole integration

```ts
import express from 'express';
import { createVerifier } from 'axiam-sdk/node';
import {
  axiamMiddleware,
  protectedResourceMetadata,
  serveProtectedResourceMetadata,
} from 'axiam-sdk/middleware';

// 1. Describe the resource server. Validated here, at construction — before any
//    route exists and before any request is served.
const metadata = protectedResourceMetadata({
  resource: 'https://mcp.example.com/mcp',
  authorizationServers: ['https://axiam.example.com'],
  scopesSupported: ['mcp:read', 'mcp:tools'],
});

// 2. Configure the guard FROM that value rather than by retyping the strings —
//    retyping is how the guard and the document come to disagree. The session
//    is the same plain `VerifiableSession` literal §10.4's feed is attached to.
const session = {
  jwksVerifier: createVerifier('https://axiam.example.com'),
  tenantHeaderValue: TENANT_UUID,
  expectedAudience: metadata.document.resource, // https://mcp.example.com/mcp
  resourceMetadataUrl: metadata.metadataUrl,    // https://mcp.example.com/.well-known/…/mcp
};

const app = express();
app.use(axiamMiddleware(session));

// 3. Publish the document. Passing `session` is what lets the SDK check that
//    the three strings agree; it throws at startup if they do not.
serveProtectedResourceMetadata(app, metadata, session);

app.post('/mcp', handler);
```

Fastify is the same three calls — `axiamPlugin(session)` instead of `axiamMiddleware`, and
the Fastify instance instead of the Express app. `serveProtectedResourceMetadata` takes
either.

A request with no credential now gets what it needs to go and get one:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
Content-Type: application/json

{"error":"authentication_failed","message":"..."}
```

and the document it points at answers without a credential:

```json
{
  "resource": "https://mcp.example.com/mcp",
  "authorization_servers": ["https://axiam.example.com"],
  "scopes_supported": ["mcp:read", "mcp:tools"],
  "bearer_methods_supported": ["header"]
}
```

**The path is derived from the resource, not chosen.** RFC 9728 §3.1 inserts
`/.well-known/oauth-protected-resource` between the authority and the path, so
`https://mcp.example.com/mcp` publishes at `/.well-known/oauth-protected-resource/mcp` and
`https://mcp.example.com` at the bare well-known path. A trailing slash is carried through
rather than trimmed — it is part of the identifier the client compares, and two resources
that differ only by it are two resources. Exactly one route is registered; a deployment
fronting several resources calls the helper once per resource.

**You do not have to order the routes.** Where the guard is mounted globally it exempts the
document's path itself, from the `resourceMetadataUrl` it was configured with — which is the
only thing that works on Fastify, where a `preHandler` hook applies to every route in its
context no matter when it was registered.

### Announcing yourself obliges you to check

**`expectedAudience` is mandatory once `resourceMetadataUrl` is set**, and every guard
factory refuses the configuration at construction, naming both options. A resource server
that publishes *"tokens for me carry this `aud`"* and then does not check `aud` has published
a claim it does not honour — and a token minted for a **different** MCP server opens it. That
is the confusion RFC 8707 exists to prevent, so it is impossible to configure rather than
merely discouraged:

```ts
axiamMiddleware({ jwksVerifier, tenantHeaderValue, resourceMetadataUrl: metadata.metadataUrl });
// ValidationError: resourceMetadataUrl: requires expectedAudience to be set on the
// same session (CONTRACT.md §28.5 rule 2) — …
```

With both set, a token carrying `aud: "axiam:user"` — a perfectly valid AXIAM token that
simply was not minted for this resource — is a 401, exactly like a token minted for
`https://other.example.com/mcp`.

### The 403 that asks for a scope

One class of 403 carries a challenge, and only one: a `requireAccess`/`requireAccessHook`
that **named a scope** whose decision came back `allowed: false` with `reasonCode:
"no_grant"`.

```ts
app.post('/mcp/tools', requireAccess(session, 'mcp:invoke', 'tools', { scope: 'mcp:tools' }), handler);
```

```http
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer error="insufficient_scope", scope="mcp:tools", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
Content-Type: application/json

{"error":"authorization_denied","message":"..."}
```

`insufficient_scope` is in the header and `authorization_denied` is in the body, and they are
not two spellings of one thing: the body is the §11 error taxonomy, unchanged, and the header
is the RFC 6750 hint. The scope named is the one the route asked for, **verbatim** — never
synthesised, never derived from `action`/`resource`, never substituted from the document's
`scopes_supported`, because where a deployment's AXIAM resource-scope names and its OAuth
scope names differ, that mapping is the operator's decision and the SDK cannot see it.

Every other 403 carries no header at all: a `requireAccess` with no `scope` argument, a
`requireRole` failure, a CSRF refusal, and — the one that matters — a decision whose
`reasonCode` is `denied_by_rule`. `no_grant` means *ask for more*, which is what a challenge
invites a client to do; `denied_by_rule` means *an administrator has already decided*, and
challenging on it would send an MCP client all the way around the authorization loop to
arrive at the identical 403. An absent or unrecognised `reasonCode` is not eligible either.

Where a route also carries a `umaChallenge` (§20.3), the UMA challenge wins: it is per-route
opt-in and carries a live ticket for the exact authority just refused, where this one is the
generic hint. Only one `WWW-Authenticate` value is ever emitted.

### The challenge says only what RFC 6750 can say

Expired, not yet valid, wrong tenant, wrong audience, bad signature, `alg` confusion, a `cnf`
the guard could not satisfy, a `sid` in the §10.4 revocation feed — all of them are
`invalid_token`, indistinguishably. The SDK's own guard never emits an `error_description`,
and adds nothing to the response that tells them apart. It is a 401 to an unauthenticated
stranger: every distinction it draws is an oracle.

`bearerChallenge` exists for the challenge you build yourself, for your own 400, and it takes
`errorDescription` for that reason alone. It **refuses rather than escapes**: RFC 6750
restricts every parameter to a character set that cannot contain `"` or `\`, so a value
needing an escape is a value that does not belong in a challenge.

```ts
bearerChallenge({
  resourceMetadataUrl: metadata.metadataUrl,
  error: 'invalid_request',
  errorDescription: 'The access token is malformed',
  scope: 'mcp:read mcp:tools',
});
// Bearer error="invalid_request", error_description="The access token is malformed",
//   scope="mcp:read mcp:tools", resource_metadata="https://mcp.example.com/.well-known/…/mcp"

bearerChallenge({ resourceMetadataUrl: metadata.metadataUrl, errorDescription: 'he said "no"' });
// ValidationError — never a challenge containing \"
```

### Validation refuses; it never repairs

Every §28.2 rule is checked by `protectedResourceMetadata` itself, and a violation throws
`ValidationError` (§2's taxonomy, unchanged — §28 adds no error type). Nothing is normalised,
trimmed, lowercased or re-encoded to make it pass: that would publish a document describing a
resource server that does not exist. The rules, in one list:

| Member | Rule |
|---|---|
| `resource` | absolute URI with a scheme and an authority, **no query and no fragment**; a trailing slash is significant |
| any URL | `https`, except on `127.0.0.1`, `[::1]` or `localhost` — there is no flag, env var or debug build that widens this |
| `authorizationServers` | at least one entry, each an issuer **verbatim** (no `?tenant_id=`), no query, no fragment, no duplicates |
| `scopesSupported` | RFC 6749 `NQCHAR` tokens, order preserved, no duplicates; an empty list **omits the member** |
| `bearerMethodsSupported` | exactly `["header"]` — this SDK's guard reads a bearer credential from the `Authorization` header alone |
| `resourceDocumentation` | an absolute URL, query and fragment permitted; omitted when absent, never `null` |

**Nothing in the document may come from a request.** `resource` and `authorizationServers`
are configuration, and this SDK offers no option to build either from the `Host` header, the
`Forwarded`/`X-Forwarded-*` family or the request URL. A document assembled from the request
is a document an attacker can point at an authorization server of their choosing — the whole
handshake redirected with one header.

Nothing in §28 is wrapped in `Sensitive<T>`, and that is a rule rather than an omission: the
document is published unauthenticated to the world and the challenge goes to a caller who has
just failed to authenticate, so both must stay readable. The corollary is the one that
matters — **no part of the presented credential reaches either of them**, in any parameter,
any header, any body or any log line the guard writes on the 401 path.

## RFC 7592 client configuration (contract 1.53, §28.12)

A client that registered itself through `POST /oauth2/register` (RFC 7591) received, once,
a `registration_client_uri` and a `registration_access_token`. With them it reads, replaces
and deletes **its own** registration:

```ts
const token = new Sensitive(storedRegistrationToken);
const current = await client.readClientRegistration(registrationClientUri, token);

// An update is a FULL replacement: start from the read, change what you mean.
current.client_name = 'Agent v2';
const updated = await client.updateClientRegistration(registrationClientUri, token, current);
await persist(updated.registration_access_token!); // the ONLY valid token from now on

await client.deleteClientRegistration(registrationClientUri, updated.registration_access_token!);
```

- The URI is used **verbatim** (its `tenant_id` query included), and only at this client's
  configured origin: another scheme, host or port — or `http` unless `baseUrl` is `http` on a
  loopback host — is refused locally with a `ValidationError` before any request.
- The token travels in `Authorization: Bearer` only, on a session-free transport: no SDK
  cookie, access token or CSRF header rides along, redirects are not followed, and a `401`
  never refreshes the SDK's session. (A browser follows redirects itself; use these
  server-side.)
- `ClientRegistration` keeps every member it does not model in `extra`, so a read passed to
  an update round-trips them; the SDK drops `registration_access_token`,
  `registration_client_uri`, `client_secret_expires_at`, `client_id_issued_at` and
  `client_secret` from the body and sets `client_id`. Both secrets are `Sensitive`.
- **Update and delete are never retried**; persist the rotated token before anything else.
  The read follows §16, but never retries a `4xx` other than `408`/`429`.
- A body with `error` is an `OAuthProtocolError` at any status (`invalid_token`,
  `invalid_client_metadata`, …); a `204` on delete resolves.

## Directory, SAML, SSF and SCIM targets (§29 – §32)

Four management namespaces, generated like every other (§27), with the call-site rules the
contract makes an SDK repeat in their TSDoc. Every write is issued once; reads retry.

```ts
import { Sensitive, setDirectoryConfigFrom, parseSpMetadataFromUrl,
         samlServiceProviderInputFrom, ssfStreamInputFrom, ssfStreamInputWith,
         scimTargetInputFrom } from 'axiam-sdk';

// §30 directory — a sparse update: undefined keeps, null CLEARS.
await client.directory.update({ group_filter: null });           // sends {"group_filter":null}
await client.directory.update({ enabled: false });                // sends {"enabled":false}
// Moving the connection (url, start_tls, bind_dn, trust_anchors_pem) requires the secret
// again — the SDK holds no copy (§30.3 rule 2).
await client.directory.update({ url: 'ldaps://dc2.corp.example', bind_secret: new Sensitive(secret) });
// set() is a replacement: start from a read (bind_secret absent keeps the stored one).
const config = setDirectoryConfigFrom(await client.directory.get());
await client.directory.set({ ...config, sync_interval_secs: 900 });

// §29 SAML — parse a draft (stores nothing), review it, create from it.
const draft = await client.saml.parseSpMetadata(parseSpMetadataFromUrl('https://sp.example/metadata'));
const sp = await client.saml.createServiceProvider(draft.service_provider);
const body = samlServiceProviderInputFrom(await client.saml.getServiceProvider(sp.id));
await client.saml.updateServiceProvider(sp.id, { ...body, display_name: 'Payroll (EU)' });

// §32 SSF and §31 SCIM targets — read-modify-write; the secret is left absent (kept).
const stream = ssfStreamInputFrom(await client.ssf.getStream(streamId));
await client.ssf.updateStream(streamId, { ...stream, description: 'rotated' });
// Lowering events_allowed? The change-taking form cuts events_requested for you (§32.2, 1.62),
// and sends events_requested and expected_updated_at exactly as read.
const read = await client.ssf.getStream(streamId);
await client.ssf.updateStream(streamId, ssfStreamInputWith(read, { events_allowed: [onlyThisOne] }));
const target = scimTargetInputFrom(await client.scimTargets.get(targetId));
await client.scimTargets.update(targetId, { ...target, push_groups: true });
```

**Map `external_id` only to an attribute that users cannot write themselves.** It decides which account a
directory entry is (§30.3 rule 11). The server answers `400` for the commonly writable ones.

- `bind_secret`, `authorization_header` and `credential` are `Sensitive` and write-only. A
  response that (wrongly) carries one of them — or `private_key_pem` on a SAML credential —
  has it dropped before it reaches you, so it surfaces in no rendering.
- `parseSpMetadata` needs **exactly one** of `metadata_url` / `metadata_xml`: both or
  neither is a local `ValidationError`.
- Enums and the `ScimTargetAuth` / `ScimTargetScope` unions are open: an unknown value
  decodes. An unknown `auth.type` / `scope.type` is refused before it is sent back.
- `getIdp` is never cached: readiness changes with every credential write.
- **`events_requested` has three meanings on an update** (§32.2): absent *resets* the stream
  to every event of `events_allowed`; `[]` is stored as the receiver's "none"; a list is
  stored as given and refused (`400`) outside `events_allowed`. `ssfStreamInputFrom` sends the
  list it read — cutting it to a lowered `events_allowed` is then your duty;
  `ssfStreamInputWith(stream, changes)` does the cut.
- An assigned `null` is "none" for `user_id` (certificate requests) and `expected_updated_at`
  (`ssf`, `scimTargets`): the key is omitted and `null` is never sent (§27.11 rule 5).

## SSF receiver (`axiam-sdk/node`, contract 1.56, §32.7)

For a relying party that **receives** AXIAM's Security Event Tokens. Node-only.

```ts
import { SsfReceiver, SetRefusedError, setErrFromReason, createOidcClient } from 'axiam-sdk/node';

const receiver = new SsfReceiver(client, {
  issuer: 'https://iam.example.com/t/<tenant-uuid>',
  audience: 'https://rp.example.com',
  jwksUri: 'https://iam.example.com/oauth2/jwks',      // or discoveryUrl
  accessTokenProvider: async () =>
    (await oidc.loginClientCredentials({ scope: 'ssf.manage' })).accessToken,
  // replayWindowMs defaults to (and may not go below) seven days; replayStore is pluggable.
  // A SET older than that window, or dated more than 300 s ahead, is refused: sync the clock.
});

// Push (RFC 8935): check the stream's Authorization header first, so that an anonymous
// sender costs no verification and no key fetch. Then verify, and answer 202 — or
// 400 {"err": …} on a refusal.
if (!authorizedPush(req.headers.authorization)) return void res.status(401).end(); // yours, constant-time
try {
  handle(await receiver.verifySet(rawBody));
  res.status(202).end();
} catch (e) {
  if (e instanceof SetRefusedError) res.status(400).json(setErrFromReason(e.reason));
  else throw e; // a NetworkError: the JWKS could not be fetched — not a verdict on the SET
}

// The default replay store is in memory: it forgets on restart and is per instance, so use a
// persistent, shared one if you act on `session-revoked` or `credential-change`.

// Poll (RFC 8936): acknowledge what you processed, refuse what failed, on the NEXT call.
let ack: string[] = [];
let setErrs = {};
for (;;) {
  const { events, refused, moreAvailable } = await receiver.poll(streamId, { ack, setErrs });
  for (const event of events) await handle(event);
  // A `replayed` SET was accepted earlier: acknowledge it, do not report it (§34.2 P2).
  ack = [...events.map((e) => e.jti), ...refused.filter((r) => r.reason === 'replayed').map((r) => r.jti)];
  setErrs = Object.fromEntries(
    refused.filter((r) => r.reason !== 'replayed').map((r) => [r.jti, setErrFromReason(r.reason)]),
  );
  // `unjudged` SETs are neither: the transmitter offers them again.
  if (!moreAvailable) await sleep(1000);
}
```

`verifySet` checks, in order: three base64url parts, `typ` `secevent+jwt`, `alg` `EdDSA` or `ES384`, the
`kid` in the configured JWKS (one forced refetch on a miss, at most once a minute), the
signature, `iss`, `aud`, the SET claim rules (no `exp`/`sub`; `jti`, `iat`, `sub_id`; one
event) and replay. A refusal is a `SetRefusedError` (an `AuthError`) with a typed `reason`;
`pushErrorCode` maps `malformed`, `invalid_type` and `replayed` to `invalid_request`, the
others to themselves. **A SET that verifies has been recorded**: acknowledge it once
processed, or a re-offer reads as `replayed`. **`poll` never keeps a `jti` it does not
return** (contract 1.59, §34.2 P1): a SET it cannot judge — the JWKS or discovery fetch
failed, or the replay store threw — is left unrecorded and listed by `jti` in `unjudged`
(neither acknowledge nor refuse it; the transmitter offers it again), while the SETs judged
in the same batch are returned as usual. When a poll accepts no SET at all it records
nothing and throws that failure instead. Once the replay store fails in a batch it is not
asked again for that batch: every later SET that verifies is unjudged as well, and `poll`
emits the §19 `ssfUnjudged` telemetry event when it returns with any SET unjudged
(contract 1.60). The default `MemoryReplayStore` is per process and
**unbounded in count** — an entry leaves only when its window expires (§34.2 P4); a
`ReplayStore` has three answers — `true` (not seen, now recorded), `false` (seen) and
**cannot answer**, which is a throw or a rejection (contract 1.60, §34.2 P4). A store that
cannot answer gives **no verdict**: `verifySet` raises a `NetworkError` with no reason code
(it is never a `SetRefusedError`, and never read as `replayed`, which `poll` would have you
acknowledge), and `poll` lists the SET in `unjudged`, records nothing for it and does not
acknowledge it, so the transmitter offers it again. Never answer `false` for "I do not know";
an answer that is neither `true` nor `false` is treated as cannot-answer. The key set is
cached for ten minutes (`JWKS_CACHE_MAX_AGE_MS`; contract 1.60 requires no more than ten), so a key
the transmitter removed stops verifying; filling an empty or expired cache is not a refetch,
but a **failed** fetch counts toward the once-a-minute limit: after a failed fill a SET inside
the minute makes no fetch and is left unjudged (§34.2 P6). A SET refused as `replayed` was accepted by this
receiver on an earlier poll: acknowledge it in `ack` rather than reporting it in `setErrs`
(§34.2 P2). `poll` never acknowledges anything itself, is not retried on a `4xx` other than
`408` and `429` — which §16 retries, as it does a transport failure and a `5xx` — and sends
no SDK cookie or session token.

## CIBA (`axiam-sdk/node`, contract 1.58, §33)

Client-initiated backchannel authentication: ask AXIAM to authenticate a user **on another
device**, then collect the tokens. On `OidcClient`; the client always authenticates, by
`clientSecret` or a §6.1 client certificate.

```ts
import { createOidcClient, isAccessDenied, isExpiredToken, CibaRequestSigner } from 'axiam-sdk/node';

// Poll mode.
const initiated = await oidc.cibaInitiate({
  scope: 'openid profile',
  loginHint: 'ada@example.com',        // exactly one of loginHint / idTokenHint
  bindingMessage: 'W4SCT',             // show the same code to your user
});
try {
  const tokens = await oidc.cibaAwait(initiated); // honours interval and slow_down; stops at expires_in
} catch (e) {
  if (isAccessDenied(e)) { /* the user refused */ }
  else if (isExpiredToken(e)) { /* nobody answered in time */ }
  else throw e;
}
```

**Ping mode** — AXIAM calls your notification endpoint; answer at once, then poll once:

```ts
const notificationToken = new Sensitive(randomBytes(32).toString('base64url'));
const initiated = await oidc.cibaInitiate({
  scope: 'openid', loginHint: 'ada', delivery: { mode: 'ping', clientNotificationToken: notificationToken },
});

app.post('/ciba/notify', express.raw({ type: '*/*' }), async (req, res) => {
  let authReqId;
  try {
    authReqId = oidc.cibaHandlePing(req.rawHeaders, req.body, notificationToken); // no I/O
  } catch {
    return res.status(401).end();
  }
  res.status(204).end();                       // answer first: AXIAM retries a slow ping
  const tokens = await oidc.cibaPoll({ authReqId }); // the outcome: tokens, access_denied, expired_token
});
// No ping after expires_in / 2? Fall back to oidc.cibaAwait(initiated).
```

**Signed form** (a client registered with `backchannel_authentication_request_signing_alg`;
required of a `fapi2` CIBA client):

```ts
const signer = await CibaRequestSigner.create('EdDSA', new Sensitive(privateKeyPkcs8Pem), 'key-1');
await oidc.cibaInitiate({ scope: 'openid', loginHint: 'ada', bindingMessage: 'W4SCT', signer });
// The form carries client authentication and `request` only; every member is inside the JWT.
```

- `cibaInitiate` is **never retried** — each accepted call may notify a person. A success
  proves nothing about the user: AXIAM answers an unknown, locked and real user alike.
- `cibaPoll` surfaces every protocol answer as an `OAuthProtocolError` and retries only
  transport failures, `408`, a bodiless `429` and a `5xx` — whatever its body, so the server's
  own `500 {"error":"server_error"}` is retried and never ends `cibaAwait` (§34.2 P8). Store its tokens before anything else:
  a request is redeemed once. Neither helper adopts the tokens as the client's credential.
- `authReqId`, `clientNotificationToken`, the signing key and the `request` JWT are
  `Sensitive` / never rendered. `CibaRequestSigner` supports PS256, ES256 and EdDSA, signs
  under exactly the algorithm given, and refuses a key that cannot (a probe signature).
- `cibaAwait` takes an injectable `clock` (`{ now(), sleep(ms) }`) for tests.

## Client quality-of-life (CONTRACT.md §16–§19)

### Retry policy (§16)

Read-only authorization checks — `checkAccess`, `can`, `batchCheck` — retry transient
failures under the contract's normative table: **3 attempts** (1 initial + 2 retries),
200 ms base, 5 s cap, **full jitter** (uniform over `[0, backoff]`), and `Retry-After`
honored as a **floor**.

> **This changed in D5.** The previous policy used a 1000 ms base, an 8 s cap, partial
> jitter, and let `Retry-After` *replace* the backoff — so a `Retry-After: 0` retried
> immediately. Worse, `withRetry` was exported and unit-tested but **never called by
> `checkAccess`**, so this SDK performed no read-only retries at all. Both are fixed, and
> the conformance tests now assert through the public API rather than against the helper.

Only failures that could plausibly succeed on a second attempt are retried — transport
errors, `408`, `429`, `5xx`. A `401` or `403` is an answer, not a transport failure, and is
surfaced after exactly one attempt. Nothing that changes server state is ever retried.

```ts
// Turn it off if you own your own retry layer — you know your deadline, this SDK doesn't.
const client = new AxiamClient({ baseUrl, tenantSlug: 'acme', retryEnabled: false });
```

There is deliberately no knob for the attempt cap, base delay or delay cap: §16.1 forbids
raising them, and eleven SDKs agreeing on one table is the point.

### Deterministic shutdown (§18)

`client.close()` releases the client's local resources. It is idempotent, and any call
afterwards rejects with a `NetworkError` naming the cause rather than silently reconnecting.

**`close()` does not log out.** It never reaches the network. The server-side session
deliberately outlives the client object — that is what lets a process restart and resume —
so a `close()` that logged out would silently end every user's session on each deploy. Call
`logout()` first if ending the session is what you want.

**`logout()` ends the session at both ends.** The client holds nothing of it from the start of the
call, whatever the server answers. If the access token has expired, or is refused, the SDK
refreshes once, privately, and logs out with the result. Only a `204` of the logout is a success;
everything else is thrown, a refused refresh included, because the session may still be live at the
server. **After a failed `logout()` do not tell the person that they are signed out.** Say that the
sign-out could not be confirmed; in a browser, where the cookies can still be valid, the person may
still be signed in. (An adopted client-credentials or device-certificate token names no session:
`logout()` discards it, sends nothing and succeeds.)

```ts
try {
  await client.logout();
  showSignedOut();
} catch {
  showSignOutNotConfirmed(); // in a browser, `logout()` can be called again
}
```

**One client, one session at a time.** A sign-in, `logout()` or `close()` overtakes everything sent
before it: late answers are not stored (on Node; a browser's cookies are the platform's), their
requests are not repeated, waiting retries are abandoned, and `listAll` and manifest `plan`/`apply`
stop before their next request. Sign-in, refresh and logout are bounded by `requestTimeoutMs` in
all, response body included.

### Telemetry hooks (§19)

Wire metrics without this package depending on any metrics library:

```ts
const client = new AxiamClient({
  baseUrl,
  tenantSlug: 'acme',
  telemetryHook: (event) => {
    if (event.type === 'requestEnd') {
      histogram.record(event.durationMs, { op: event.operation, outcome: event.outcome });
    } else if (event.type === 'retry') {
      counter.add(1, { op: event.operation, attempt: event.attempt });
    }
  },
});
```

- **A hook that throws cannot fail the operation that fired it.** Telemetry is not permitted
  to fail an authorization check.
- **No event payload can carry a token.** `TelemetryEvent` is a closed union with a fixed
  field set — this surface exists to be shipped to a metrics backend.
- **Path templates, not URLs**, so a metric label cannot become a cardinality bomb.

One `requestStart`/`requestEnd` pair is emitted **per attempt**, so you can count real wire
calls. `SsfReceiver.poll` also emits `ssfUnjudged` when it returns leaving SETs unjudged
(contract 1.60), one per failure category with a count, so an outage it cannot raise is
still visible. See [`examples/telemetry-hook.ts`](examples/telemetry-hook.ts), including the
OpenTelemetry mapping.

### Decision memo (§17) — opt-in, off by default

An optional TTL-bounded cache for `checkAccess` results. **Disabled by default**, because
§11.2 rule 6's ban on caching authorization decisions is still the default behaviour.

```ts
const client = new AxiamClient({
  baseUrl,
  tenantSlug: 'acme',
  decisionMemoTtlMs: 5000, // 0 = off, which is the default
});
```

**What you are accepting.** The staleness bound is the TTL, in *both* directions: a grant
revoked on the server can still read as allowed for up to the TTL, and a grant just added
can still read as denied for up to the TTL.

> **Reads-your-own-writes is not guaranteed.** An admin UI that grants a role and
> immediately re-checks is the case that breaks, and it breaks silently. If that is your
> workload, leave this off.

The TTL is clamped to 5000 ms rather than rejected. Allows and denies are memoized
identically — asymmetric caching would leak which outcome occurred through latency.
Failures are never memoized: caching a transport error as a deny would turn a blip into a
TTL-long outage. The memo is cleared on `login`, `verifyMfa`, `refresh` and `logout`, since
entries are keyed by subject rather than by session.

## Management API (CONTRACT.md §27)

Everything above assumes a populated tenant. `login` signs a user in,
`checkAccess` asks about a resource, `verifyWebhook` checks a delivery signature — and
none of them can create the user, declare the resource or register the webhook. The
management surface is the part that can: **202 operations across 29 namespaces**,
generated from `management-registry.json`, which is the whole server API minus what other
contract sections own and minus organization creation and deletion (§27.0 keeps those out
of reach of a client library on purpose).

```ts
const page  = await client.users.list({ limit: 50 });
const every = await client.users.listAll({ limit: 200 });
const found = await client.users.list({ limit: 50, search: 'ada' });
const role  = await client.roles.get(roleId);
await client.roles.assignToUser(roleId, { user_id: userId });
```

Operations hang off **namespace handles** rather than the client. Nineteen namespaces have a
`list` and nineteen a `get`, so flattening them would need a disambiguating prefix invented
once per operation — and would bury the eight §1 methods most callers want under five times
as many they do not. Acquiring a handle performs no I/O. `client.management.users` is the
same handle as `client.users`, for call sites that read better with the namespace spelled
out.

Every management call goes through the session's existing axios instance, so it inherits
CSRF forwarding (§3), the cookie jar (§4), the `X-Tenant-ID` header (§5), the TLS policy
(§6), the reactive single-flight refresh the response interceptor already performs (§9),
the retry policy (§16) and telemetry (§19). None of it is reimplemented, and none of it can
be forgotten per-operation.

**Field names are the server's, verbatim** — `resource_type`, `is_global`, `user_id`. A
management surface is read alongside the API docs, and a casing translation layer over 136
generated types is both a lot of code and a class of bug; what you read in `openapi.json`
is what you write here. The hand-curated §1 types (`AccessCheck`) keep their camelCase.

**`search` is on the page request, and the server does the filtering.** All twenty
paginated operations take it:

```ts
const page = await client.users.list({ limit: 50, search: 'ada' });
const all  = await client.users.listAll({ limit: 200, search: 'ada' });
```

It is matched case-insensitively against the identifying fields of whatever is being
listed — a name or username, plus the record id, so a UUID out of a log line pastes in
as-is. Three consequences worth knowing:

- **`total` counts matches, not rows**, because the filter is applied before
  `offset`/`limit`. That is what lets a pager built on it show a page count belonging to
  the result set it is paging. Filtering a page in JS after the fetch gives you neither.
- **`listAll` carries the term across the whole walk**, so it returns the matches and not
  the matches followed by the unfiltered tail.
- **A blank term is no term.** `search: ''` and `search: '   '` send no `search` parameter
  at all, so a box that fires on every keystroke does not ask a different question once it
  has been cleared. The server also caps the term's length; this SDK does not copy that
  cap, because a client-side truncation the server would not have made is a silently
  different query.

**Three model fields arrived with contract 1.31 (§27.11).** `Tenant.kind` says whether a
tenant is ordinary or its organization's own scope, and is absent on a row written before
that scope existed. `MtlsTrustAnchorResponse.trusted_anchors` is absent when nothing was
reloaded — which is *not* zero: "the listener trusts no CAs" and "there was no listener to
ask" are different states, and only one is a problem. `restart_required` can be `true` beside a
number, so do not derive one from the other. `Certificate.bound_service_account_id`
is resolved by `certificates.list()` and absent from `get`; the SDK does not issue a second
request to fill it in.

**Generated enums are open.** Each is a literal union with a trailing `(string & {})` arm,
so a value this SDK's copy of the spec does not list reaches you as itself rather than
being asserted out of existence. The named arms still autocomplete and still narrow; what
the extra arm removes is the illusion that an exhaustive `switch` over them is exhaustive.

### Five things that bite

**Reads retry; writes never do.** Not even the idempotent-looking ones.
`certificates.generate()` twice mints two certificates; `serviceAccounts.rotateSecret()`
twice invalidates the secret the first call returned and you already stored.

**Seventeen `PUT`s patch, four replace.** A sparse update sends only the fields you set — an
unset field is *absent* from the wire body, not `null`, so it is left unchanged. But
`settings.setOrg()`, `emailConfig.setOrg()`, `webauthnPolicy.set()` and
`caCertificates.setMtlsTrustAnchor()` **replace**: what you omit is not preserved. Their
request types have required fields, so a half-filled one does not typecheck — which is the
point, since sending a subset of `SetOrgSettings` resets the other eighteen.

**Seven calls return a secret exactly once.** Creating a service account or an OAuth2
client, minting a SCIM token, generating a certificate, a CA, a signing CA or a PGP key.
The field is `Sensitive<string>`: `JSON.stringify` gives `"[SENSITIVE]"`, `.expose()` gives
the value. No later `get` returns it again, and the `get` projection has no field where it
was — so nothing tells you it is missing.

**404 means "absent, or not yours."** The server answers 404 for a resource in another
tenant deliberately: a distinguishable "exists but not yours" lets a caller enumerate
another tenant's ids.

```ts
try {
  await client.users.get(id);
} catch (e) {
  if (e instanceof NotFoundError) { /* absent, or another tenant's */ }
  else if (e instanceof ConflictError) { /* 409 — the name is taken */ }
  else if (e instanceof ValidationError) { for (const f of e.fields) { /* 400, per field */ } }
}
```

All three are real subclasses of the §2 types — `NotFoundError` and `ConflictError` extend
`AuthzError`, `ValidationError` extends `NetworkError` — so `e instanceof AuthzError`
written before §27 still catches the first two.

**`orgId` and `tenantId` default from the client**, and are overridable per handle with
`.inOrg(id)` / `.forTenant(id)`. A client built with a *slug* fails locally, with no
request, on any route that needs the UUID — the SDK will not resolve a slug behind your
back.

### Declarative manifests (§27.6, §27.7)

Calling 202 operations one at a time is rarely what an application wants. What it does at
start-up, in a migration, or in a test fixture is assert a shape:

```ts
import { defineManifest, Sensitive } from 'axiam-sdk/rest';

export const desired = defineManifest({
  resources: [
    { key: 'docs', name: 'documents', resourceType: 'collection',
      scopes: [{ key: 'draft', name: 'draft', description: 'Unpublished' }] },
  ],
  permissions: [{ key: 'read', action: 'document:read', description: 'Read a document' }],
  roles: [{ key: 'editor', name: 'Editor', description: 'Edits documents',
            grants: [{ permission: 'read', scopes: ['draft'] }] }],
  groups: [{ key: 'staff', name: 'Staff', description: 'The team', roles: ['editor'] }],
  users: [{ key: 'alice', username: 'alice', email: 'alice@example.com',
            initialPassword: new Sensitive(pw), groups: ['staff'] }],
});

const plan = await client.manifest.plan(desired);   // reads only — no writes
const report = await client.manifest.apply(desired);
```

`defineManifest` keeps the literal key types *and* validates immediately — a dangling
cross-reference throws where the manifest is written, which for a config module is import
time, rather than on the first `plan` against production.

`plan()` issues `GET`s and nothing else. It matches each spec by its natural key — a user's
`username`, a role's `name`, a scope's `name` within its resource — and returns the ordered
actions that would reconcile the tenant.

- **No subject, role or resource is ever deleted.** A manifest is usually a *subset* of a
  tenant's truth, and a prune would turn "make sure these three roles exist" into "delete the
  other forty". There is no prune option, deliberately. The one thing `apply` takes away is a
  role assignment: see "One role on several scopes" below.
- **A field the manifest does not state is never a difference**, so `apply` is safe against
  a tenant that also holds hand-made state.
- **Applying twice converges**: the second plan is all `no-change`. That is what makes
  re-running after a failure safe.
- **There is no transaction** across 202 independent HTTP endpoints, and `ApplyReport` does
  not pretend there is. If step 12 of 30 fails, steps 1–11 have happened; the report says
  which, execution stops rather than continuing blindly, and there is no `rollback` —
  because this SDK could not honour one.

#### Metadata, resource-scoped bindings, and service accounts (§27.6.1, contract 1.51)

```ts
const desired = defineManifest({
  resources: [
    { key: 'site1', name: 'site-1', resourceType: 'site', metadata: { owner: 'ops' } },
  ],
  roles: [{ key: 'concierge', name: 'Concierge', description: 'Concierge' }],
  users: [
    {
      key: 'ann', username: 'ann', email: 'ann@example.com',
      initialPassword: new Sensitive(pw),
      // A role key is still plain — this keeps compiling and meaning what it
      // always meant. The scoped shape is a resource-scoped object instead.
      roles: [{ role: 'concierge', resource: 'site1', inherit: false }],
    },
  ],
  serviceAccounts: [
    { key: 'fleet', name: 'device-fleet', roles: ['concierge'] },
  ],
});

const report = await client.manifest.apply(desired);
const created = report.steps.find((s) => s.action.target === 'service-account')!;
if (created.outcome.status === 'created' && created.outcome.serviceAccountSecret) {
  // The ONLY place this manifest ever surfaces a service account's secret —
  // apply() never rotates one to reconcile anything. Store it now.
  saveSecret(created.outcome.serviceAccountSecret.expose());
}
```

- **`resources[].metadata`** drifts by JSON equality of the whole object, independent of
  key order, never a key-by-key merge; an unstated `metadata` is silent, and a stated
  `{}` matches what the server holds for none.
- **A role binding takes either shape** — a plain key (tenant-wide) or
  `{ role, resource?, inherit? }`. `inherit` reaches the wire only as `false`. A global role bound
  here with `inherit: false` is refused before any request.
- **One role on several scopes** (contract 1.75). The same role may be listed for one subject at
  several resources, tenant-wide included: `roles: ['concierge', { role: 'concierge', resource:
  'site1' }]`. Only the same resource (or tenant-wide) twice is refused. **For a subject and role
  the manifest names, the listed scopes are the complete list: `apply` removes (unassigns) an
  assignment of that role on a scope the manifest does not list.** Run `plan` first and read the
  `remove` actions. A role the subject holds and `roles[]` does not name is left alone, and so is a
  subject with no `roles`.
  - Moving a role is a `create` and a `remove`, and the new assignment is made first, so nothing
    both states give is lost in between. If the unassign fails, both remain and the message says
    which; run `apply` again. AXIAM's own `404` on an unassign (`error` is `not_found`) means the
    assignment is already gone: it counts as removed. Any other `404`, a gateway's for example, fails
    the step. A direct `roles.unassignFrom*` call still fails with `NotFoundError`.
  - A changed `inherit` on one scope is `unassign` then `assign`; a failed re-assign restores the
    previous binding and reports both outcomes as a `'rebind-failed'` step.
    If the process ends between the two calls, the subject holds neither until the next `apply`; losing a role that carries a `deny` grant widens access meanwhile.
    The same holds when the unassign succeeds and both the assign and the restore fail. After such a
    failure, run `plan` and look before running `apply` again.
  - `plan` and `apply` of one client wait for each other, so a run never reads between another's
    unassign and assign. Another client or process is not waited for.
  - A new assignment carries the `tenant_scope` the subject's other assignments of that role share.
    When they differ, `plan` throws `ValidationError`: make that one with `roles.assignTo*`. A role
    the subject does not hold yet is assigned without one, which in an organization's scope reaches
    every tenant of the organization.
  - **Moving a role or giving it a second scope needs AXIAM 1.8.0 or later.** An older server answers `409` to the `create`; `apply` stops there, unassigns nothing,
    and the subject keeps what it had.
- **A grant's `effect` and scopes are reconciled** (contract 1.77, §27.6.1 item 5). A grant the role
  holds with another stated `effect` or other stated scopes is an `update`: `apply` revokes it and
  grants it again. An omitted `effect` or `scopes` keeps the held value; `scopes: []` means the whole
  resource. A refused revoke leaves the old grant. If the new grant is refused, the step is `failed`
  with `holdsNeither: true`: the role holds neither grant until the next `apply`, and **losing a
  `deny` grant widens access**.
- **`serviceAccounts`** reconciles by `name`, which the server does not enforce as unique —
  `plan()` fails client-side, before any write, if more than one existing account matches.
  Only `description` is reconciled by `Update`.
- **Declines.** `webhooks` is not a manifest namespace in this SDK — the contract names it
  without specifying it, and no consumer has asked for it.

Codebases that already declare their domain with classes get decorators instead:

```ts
@AxiamResource({ key: 'docs', name: 'documents', resourceType: 'collection' })
@AxiamScope({ key: 'draft', name: 'draft', description: 'Unpublished' })
class Documents {}

@AxiamRole({ key: 'editor', name: 'Editor', description: 'Edits documents' })
@AxiamGrant({ permission: 'read', scopes: ['draft'] })
class Editor {}

const shape = collectManifest(Documents, ReadDocument, Editor);
```

TypeScript has two decorator dialects and this SDK's own `tsconfig.json` deliberately
enables neither — so these are dual-protocol plain functions that work under both, and
under neither: `AxiamResource(spec)(Documents)` is exactly what the `@` syntax desugars to.

`@AxiamServiceAccount({ key, name, roles })` (contract 1.51) joins the set the same way.

#### The `network` namespace in a manifest (§27.6.2, contract 1.62)

```ts
const desired = defineManifest({
  network: {
    policy: { sessionTimeoutMaxSecs: 7200 },                    // a singleton: the tenant's cap
    segments: [
      { key: 'staff', site: 'hq', kind: 'access', name: 'staff', vlanId: 20, rank: 1,
        filterIds: ['acl-a', 'acl-b'] },
    ],
    profiles: [{ segment: 'staff', sessionTimeoutSecs: 3600, filterId: 'acl-a' }],
  },
});
const report = await client.manifest.apply(desired);
const failed = failure(report);        // failed?.reasonCode: 'stale_version', 'duplicate_vlan', …
```

- A segment is keyed by **site + kind + name**, `kind` being the wire spelling (`access` or
  `quarantine`); a profile by **its segment**; the policy is a singleton. The order is policy,
  segments, profiles. The namespace is human-only: a service-account token meets `401`.
- Every stated member is compared with the value **as the read returns it**: a profile's
  effective (clamped) timeout, and `filterIds` as a *set* (a reorder is `no-change`; a name
  listed twice is refused by `plan` and `apply` with no request made). A timeout stated above
  the tenant's cap is an `update` the server refuses with `403`; `apply` reports it and stops.
- An `update` is a full, version-conditional replacement built from the read: members you
  did not state are carried, a stated `null` is left out, and a profile's `segment_version`
  is the version of this apply's own segment write when there was one. Nothing is retried or
  re-read: a `409` is that action's failure, and `outcome.reasonCode` names it.
- **No pruning.** As for every other namespace here, `apply` never deletes; this SDK has no
  prune option for `network` either (§27.10).

### Examples

- [`examples/management-basics.ts`](examples/management-basics.ts) — the imperative surface
  and the rules above, one at a time.
- [`examples/management-manifest.ts`](examples/management-manifest.ts) — both declarative
  forms end to end.
- [`examples/device-mtls-provisioning.ts`](examples/device-mtls-provisioning.ts) —
  provisioning an IoT device and its mTLS identity: anchor the CA, create the service
  account, generate the certificate, bind it, then authenticate with it. This is the flow
  §27 exists for; before it, every step but the last had to happen out of band.

### Regenerating

`src/management/models.ts` and `src/management/ops/` are generated and committed. After
re-vendoring `management-registry.json` or `openapi.json`:

```bash
npm run gen-management          # regenerate
npm run gen-management:check    # what CI runs
```

## Error handling

Every persona throws the three CONTRACT.md §2 error types — `AuthError`, `AuthzError`,
`NetworkError` — plus one `AuthError` **sub-type**, `OAuthProtocolError`, for RFC 6749
protocol errors from `/oauth2/*` (its `message` is always `"<error>: <error_description>"`,
and `instanceof AuthError` still matches it):

```typescript
import { AuthError, AuthzError, NetworkError } from 'axiam-sdk';

try {
  await client.can('read', 'doc:1');
} catch (err) {
  if (err instanceof AuthError) {
    // re-authenticate
  } else if (err instanceof AuthzError) {
    // caller lacks permission
  } else if (err instanceof NetworkError) {
    // transport-level failure
  }
}

// OAuth2 protocol errors are AuthError sub-types (CONTRACT.md §2, §12.3 rule 3)
import { OAuthProtocolError } from 'axiam-sdk';

try {
  await oidc.oidcRefresh({ refreshToken });
} catch (err) {
  if (err instanceof OAuthProtocolError && err.error === 'invalid_grant') {
    // the refresh token was revoked or already used — re-authenticate
  }
}
```

## Security notes

- Token-carrying values are wrapped in `Sensitive<T>` — `toString()`/`toJSON()`/
  `util.inspect` all redact to `[SENSITIVE]`; the raw value is only reachable via an
  explicit accessor (CONTRACT.md §7).
- Strict TLS verification is always on; the only server-trust escape hatch is the
  constructor's `customCa` option for self-signed development environments (CONTRACT.md §6).
  The Node JWKS fetch behind `verifyAccessToken` / `verifyIdToken` honours it too, and presents
  the client identity only to the client's own origin, never to a `jwks_uri` on another host.
- Optional mutual TLS (mTLS): a PEM `clientCert`/`clientKey` client identity (Node only) is
  presented on both REST and gRPC without ever relaxing server verification (CONTRACT.md §6.1).
- AMQP messages are HMAC-SHA256 verified before your handler ever sees them; verification
  failures are nacked without requeue (CONTRACT.md §8).
- The OIDC relying-party flow is PKCE **S256**-only (`plain` is not implemented), ID tokens are
  `EdDSA`-only and validated on every exchange with no opt-out, and login state
  (`state`/`nonce`/`code_verifier`) is never stored inside the SDK (CONTRACT.md §12).

## Release / versioning

Tagged releases follow the plain `vX.Y.Z` convention (e.g. `v1.0.0`). CI runs the full
gate suite (build, test, SC#1 bundle-and-grep, CJS-require smoke, token-leak, TLS-lint,
`npm publish --dry-run`) on every pull request, and publishes to npm with
[provenance](https://docs.npmjs.com/generating-provenance-statements) only when a `vX.Y.Z`
tag is pushed from `main` and its version matches `package.json`. The same tag publishes
the TypeDoc API reference to this repo's GitHub Pages site.

## Building from source

The gRPC stubs under `src/gen/` are generated from `proto/` by
[buf](https://buf.build) and ts-proto, and are deliberately not committed. Both tools are
devDependencies pinned by `package-lock.json`, so `npm ci` is all a source build needs. Without the
stubs the build, the type check and the gRPC tests fail:

```bash
npm ci
npm run generate   # buf generate → src/gen (also runs automatically via prebuild)
npm run build
npm test
```

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).
