// Linking a sign-in provider to an existing account (CONTRACT.md §38,
// contract 1.74).
//
// Five self-service operations on the signed-in person's own account: the
// browser link (list, start, complete, unlink) and the native ID-token link.
// They sit on the client beside the §25 account-lifecycle operations, not in a
// §27 namespace — the registry excludes them (§27.0, §38.4) — and the
// administrator's half, `users.invite_provider_link`, is generated.
//
// Isomorphic on purpose. Every one of them is an ordinary authenticated JSON
// request to `/api/v1`, so they work wherever `AxiamClient` does: the browser,
// Node and React Native. What differs between personas is only how the
// browser-binding cookie of rule 10 travels, and that is the session's
// business (the browser's own cookie store with credentials on the request, or
// the Node persona's jar), not this module's.

import type { AxiosRequestConfig } from 'axios';
import { AxiamError, mapHttpStatusToError, NetworkError, Sensitive, sanitizeAxiosError } from '../core/index.js';
import { ConflictError, NotFoundError, ValidationError, parseFieldErrors } from '../management/errors.js';
import type { AxiamClient } from './client.js';
import { NO_REFRESH_REPLAY } from './interceptors.js';

const LINKS = '/api/v1/users/me/federation-links';
const LINK_START = '/api/v1/users/me/federation-links/start';
const LINK_COMPLETE = '/api/v1/users/me/federation-links/complete';
const LINK_NATIVE = '/api/v1/users/me/federation-links/native';

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/**
 * A provider's kind — `google`, `apple`, `github`, `generic_oidc`, … — decoded
 * as an **open** set: a kind this SDK does not list reaches the caller as
 * itself rather than failing the response it arrived in (§38.5 test 3).
 */
export type ProviderKindName =
  | 'google'
  | 'apple'
  | 'facebook'
  | 'github'
  | 'microsoft'
  | 'generic_oidc'
  // eslint-disable-next-line @typescript-eslint/ban-types
  | (string & {});

/** A provider's protocol, decoded as an open set (§38.5 test 3). */
export type ProviderProtocol =
  | 'OidcConnect'
  | 'OAuth2'
  | 'Saml'
  // eslint-disable-next-line @typescript-eslint/ban-types
  | (string & {});

/** One provider identity linked to the caller's account (`LinkedProviderResponse`). */
export interface LinkedProvider {
  /** The link's id — what `AxiamClient.unlinkProvider` takes. */
  id: string;
  /** The federation provider. */
  federationConfigId: string;
  /** The provider's display name, as the sign-in page shows it. */
  providerName: string;
  /** The provider's kind. */
  providerKind: ProviderKindName;
  /**
   * The provider account that is linked, as its owner can recognise it: the
   * email the provider reported, or its subject masked to the last four
   * characters (§38.1 rule 3). **Show it to the person** before calling the
   * link done (§38.1 rule 13).
   */
  externalAccount: string;
  /** The email the provider reported when the link was made, if any. */
  externalEmail?: string;
  /** When the link was made (RFC 3339). */
  createdAt: string;
}

/** A provider the caller could link (`LinkableProviderResponse`). */
export interface LinkableProvider {
  /** The federation config id — what `AxiamClient.startProviderLink` and `AxiamClient.linkProviderIdToken` take. */
  id: string;
  /** Display name. */
  providerName: string;
  /** Kind. */
  providerKind: ProviderKindName;
  /** `OidcConnect`, `OAuth2` or `Saml` (open). */
  protocol: ProviderProtocol;
  /**
   * Whether the browser link flow supports it. `false` for SAML providers and
   * for Sign in with Apple, which is linked from an app with a native ID token.
   */
  linkableInBrowser: boolean;
  /** Whether an app may link it with a native ID token (the provider lists its app client IDs). */
  linkableWithNativeToken: boolean;
}

/** `list_my_provider_links`'s answer (`MyFederationLinksResponse`). */
export interface MyProviderLinks {
  /** The caller's links. */
  links: LinkedProvider[];
  /** The providers effective for the caller's tenant. */
  providers: LinkableProvider[];
}

/** `start_provider_link`'s answer (`StartFederationLinkResponse`). */
export interface ProviderLinkStart {
  /**
   * The provider's authorization URL. **The application** sends the browser
   * there; the SDK never opens it (§38.1 rule 11).
   */
  authorizeUrl: string;
  /**
   * The `state` the provider will return to `redirectUri`. Not a secret, but
   * single-use: pass it, with the returned `code`, to `AxiamClient.completeProviderLink`.
   */
  state: string;
  /** Seconds until the link attempt expires (ten minutes on the server). */
  expiresInSecs: number;
}

/**
 * The outcome of a link (`FederationLinkResultResponse`) — a success in both
 * forms: `alreadyLinked: true` means this identity was already linked to the
 * caller and nothing changed (§38.1 rule 3, rule 12).
 */
export interface ProviderLinkResult {
  /** The link. `link.externalAccount` is what to show the person (§38.1 rule 13). */
  link: LinkedProvider;
  /** `true` when the identity was already linked to the caller and nothing was written. */
  alreadyLinked: boolean;
}

/**
 * The nonce argument of `AxiamClient.linkProviderIdToken`: the **raw** nonce —
 * wrapped, bare, or as the `{ raw, hashed }` pair `nativeNonce()` (Node,
 * `axiam-sdk/node`) returns, of which only `raw` is sent.
 */
export type RawProviderNonce =
  | Sensitive<string>
  | string
  | {
      /** The raw nonce. The pair's `hashed` member, if any, is what the provider SDK was given and is not sent. */
      readonly raw: Sensitive<string> | string;
    };

// ---------------------------------------------------------------------------
// Wire shapes
// ---------------------------------------------------------------------------

interface LinkedProviderWire {
  id: string;
  federation_config_id: string;
  provider_name: string;
  provider_kind: string;
  external_account: string;
  external_email?: string | null;
  created_at: string;
}
interface LinkableProviderWire {
  id: string;
  provider_name: string;
  provider_kind: string;
  protocol: string;
  linkable_in_browser: boolean;
  linkable_with_native_token: boolean;
}
interface MyLinksWire {
  links?: LinkedProviderWire[];
  providers?: LinkableProviderWire[];
}
interface StartWire {
  authorize_url: string;
  state: string;
  expires_in_secs: number;
}
interface ResultWire {
  link: LinkedProviderWire;
  already_linked: boolean;
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/** `GET /api/v1/users/me/federation-links` (§38, row 1). */
export async function listMyProviderLinks(client: AxiamClient): Promise<MyProviderLinks> {
  client.ensureOpen();
  const wire = await send<MyLinksWire>(client, 'listMyProviderLinks', { method: 'GET', url: LINKS });
  return {
    links: (wire?.links ?? []).map(linkFromWire),
    providers: (wire?.providers ?? []).map(providerFromWire),
  };
}

/** `POST /api/v1/users/me/federation-links/start` (§38, row 1). */
export async function startProviderLink(
  client: AxiamClient,
  federationConfigId: string,
  redirectUri: string,
  currentPassword: Sensitive<string> | string,
  invitationToken?: Sensitive<string> | string,
): Promise<ProviderLinkStart> {
  client.ensureOpen();
  const body: Record<string, string> = {
    federation_config_id: federationConfigId,
    // §38.1 rule 11: verbatim — never normalised or validated here.
    redirect_uri: redirectUri,
    current_password: expose(currentPassword),
  };
  // §38.5 test 1: omitted, never `null`, when not given.
  if (invitationToken !== undefined) body.invitation_token = expose(invitationToken);
  const wire = await send<StartWire>(client, 'startProviderLink', {
    method: 'POST',
    url: LINK_START,
    data: body,
    // §38.1 rule 10: the response sets the browser-binding cookie; a browser
    // must accept it (and send it back on `complete`).
    withCredentials: true,
    [NO_REFRESH_REPLAY]: true,
  });
  return { authorizeUrl: wire.authorize_url, state: wire.state, expiresInSecs: wire.expires_in_secs };
}

/** `POST /api/v1/users/me/federation-links/complete` (§38, row 1). */
export async function completeProviderLink(
  client: AxiamClient,
  state: string,
  code: Sensitive<string> | string,
): Promise<ProviderLinkResult> {
  client.ensureOpen();
  const wire = await send<ResultWire>(client, 'completeProviderLink', {
    method: 'POST',
    url: LINK_COMPLETE,
    data: { state, code: expose(code) },
    // §38.1 rule 10: refused `401` without the cookie `start` set.
    withCredentials: true,
  });
  return resultFromWire(wire);
}

/** `DELETE /api/v1/users/me/federation-links/{link_id}` with a JSON body (§38, row 1). */
export async function unlinkProvider(
  client: AxiamClient,
  linkId: string,
  currentPassword: Sensitive<string> | string,
): Promise<void> {
  client.ensureOpen();
  await send<void>(client, 'unlinkProvider', {
    method: 'DELETE',
    url: `${LINKS}/${encodeURIComponent(linkId)}`,
    data: { current_password: expose(currentPassword) },
    headers: { 'Content-Type': 'application/json' },
    [NO_REFRESH_REPLAY]: true,
  });
}

/** `POST /api/v1/users/me/federation-links/native` (§38, row 3). */
export async function linkProviderIdToken(
  client: AxiamClient,
  provider: string,
  idToken: Sensitive<string> | string,
  nonce: RawProviderNonce,
  currentPassword: Sensitive<string> | string,
): Promise<ProviderLinkResult> {
  client.ensureOpen();
  const wire = await send<ResultWire>(client, 'linkProviderIdToken', {
    method: 'POST',
    url: LINK_NATIVE,
    data: {
      // Verbatim, as §37.2 rule 2 sends it: a UUID or the `provider_slug`.
      provider,
      id_token: expose(idToken),
      // The RAW nonce, byte for byte (§38.4, §37.2 rule 3) — never hashed here.
      nonce: expose(rawNonce(nonce)),
      current_password: expose(currentPassword),
    },
    [NO_REFRESH_REPLAY]: true,
  });
  return resultFromWire(wire);
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

function expose(value: Sensitive<string> | string): string {
  return typeof value === 'string' ? value : value.expose();
}

function rawNonce(nonce: RawProviderNonce): Sensitive<string> | string {
  if (typeof nonce === 'string' || nonce instanceof Sensitive) return nonce;
  return nonce.raw;
}

function linkFromWire(w: LinkedProviderWire): LinkedProvider {
  const out: LinkedProvider = {
    id: w.id,
    federationConfigId: w.federation_config_id,
    providerName: w.provider_name,
    providerKind: w.provider_kind,
    externalAccount: w.external_account,
    createdAt: w.created_at,
  };
  if (typeof w.external_email === 'string') out.externalEmail = w.external_email;
  return out;
}

function providerFromWire(w: LinkableProviderWire): LinkableProvider {
  return {
    id: w.id,
    providerName: w.provider_name,
    providerKind: w.provider_kind,
    protocol: w.protocol,
    linkableInBrowser: w.linkable_in_browser,
    linkableWithNativeToken: w.linkable_with_native_token,
  };
}

function resultFromWire(w: ResultWire): ProviderLinkResult {
  return { link: linkFromWire(w.link), alreadyLinked: w.already_linked === true };
}

/**
 * Issue one request — exactly one (§38.1 rule 12): no §16 retry on any
 * status, a transport failure included, and the requests that carry
 * `current_password` are marked so the §9 guard does not replay them after a
 * `401` either.
 */
async function send<T>(
  client: AxiamClient,
  operation: string,
  config: AxiosRequestConfig & { [NO_REFRESH_REPLAY]?: boolean },
): Promise<T> {
  try {
    const response = await client.session.axios.request<T>({
      ...config,
      // §5.2.2 rule 4: sent as normal on self-service calls; the server
      // decides which tenant a call about the caller's own account is in.
      headers: { ...client.actingTenantHeaders(), ...(config.headers as Record<string, string> | undefined) },
    });
    return response.data;
  } catch (err) {
    throw mapLinkError(operation, err);
  }
}

/**
 * §38.2: `400` → `NetworkError` (a `ValidationError`), `401` → `AuthError`,
 * `403` → `AuthzError`, `404` → the §27 `NotFoundError`, `409` → `AuthzError`
 * (a `ConflictError`), `429` → `NetworkError` (§3's rate-limit row).
 *
 * The server's own message is kept (it never echoes a secret); the request —
 * its body and headers — never reaches an error (`sanitizeAxiosError`).
 */
function mapLinkError(operation: string, err: unknown): Error {
  // Already classified by the response interceptor: a 401 it did not replay,
  // or a refresh that failed.
  if (err instanceof AxiamError) return err;
  const response = err && typeof err === 'object' && 'response' in err
    ? (err as { response?: { status?: number; data?: unknown } }).response
    : undefined;
  const status = response?.status;
  if (status === undefined) {
    return new NetworkError(`${operation} request failed`, sanitizeAxiosError(err));
  }
  const body = response?.data;
  const detail = serverMessage(body);
  const message = detail ? `${operation}: ${detail}` : `${operation} failed`;
  if (status === 400) return new ValidationError(operation, status, message, parseFieldErrors(body));
  if (status === 404) return new NotFoundError(operation, message);
  if (status === 409) {
    const code = (body as { reason_code?: unknown } | null | undefined)?.reason_code;
    return new ConflictError(operation, message, typeof code === 'string' ? code : undefined);
  }
  return mapHttpStatusToError(status, message, { cause: err, body });
}

function serverMessage(data: unknown): string | undefined {
  if (typeof data === 'string' && data.length > 0) return data;
  if (data && typeof data === 'object') {
    const record = data as { message?: unknown; error_description?: unknown; error?: unknown };
    for (const candidate of [record.message, record.error_description, record.error]) {
      if (typeof candidate === 'string' && candidate.length > 0) return candidate;
    }
  }
  return undefined;
}
