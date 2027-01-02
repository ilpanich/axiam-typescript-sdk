// Linking a sign-in provider to an existing account (CONTRACT.md §38,
// contracts 1.74 and 1.75).
//
// Self-service operations on the signed-in person's own account: the browser
// link (list, start, complete, unlink), the native ID-token link, the step-up
// at a linked provider, and the link offers of a provider sign-in.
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

import type { SecondFactorProof } from './secondFactor.js';
import { uuidSegment } from '../core/url.js';
import type { AxiosRequestConfig } from 'axios';
import {
  AxiamError,
  errorDetailsFromBody,
  mapHttpStatusToError,
  NetworkError,
  Sensitive,
  sanitizeAxiosError,
} from '../core/index.js';
import { ConflictError, NotFoundError, ValidationError, parseFieldErrors } from '../management/errors.js';
import type { AxiamClient } from './client.js';
import { NO_REFRESH_REPLAY } from './interceptors.js';

const LINKS = '/api/v1/users/me/federation-links';
const LINK_START = '/api/v1/users/me/federation-links/start';
const LINK_COMPLETE = '/api/v1/users/me/federation-links/complete';
const LINK_NATIVE = '/api/v1/users/me/federation-links/native';
const LINK_NATIVE_START = '/api/v1/users/me/federation-links/native/start';
const STEP_UP_START = '/api/v1/users/me/federation-links/step-up/start';
const STEP_UP_COMPLETE = '/api/v1/users/me/federation-links/step-up/complete';
const OFFER_COMPLETE = '/api/v1/users/me/federation-links/offer/complete';
const OFFER = '/api/v1/auth/federation/link-offer';
const OFFER_DECLINE = '/api/v1/auth/federation/link-offer/decline';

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
  /**
   * Whether a new sign-in at this provider can confirm a change to the links
   * (§38.1 rule 14). `true` is no promise: the provider may turn out not to say
   * when the person signed in. `undefined` when the server did not say.
   */
  canStepUp?: boolean;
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

/**
 * How the account confirms a change to its links, decoded as an open set:
 * `password` (send {@link LinkProof.password}), `provider` (step up at a linked
 * provider whose `canStepUp` is `true`) or `unavailable` (see
 * {@link FirstPasswordKind}).
 */
export type LinkStepUpKind =
  | 'password'
  | 'provider'
  | 'unavailable'
  // eslint-disable-next-line @typescript-eslint/ban-types
  | (string & {});

/**
 * How an account that cannot confirm a change gets a password, decoded as an
 * open set: `reset_mail` ("forgot password" works), `verify_email_first` (after
 * verifying the address) or `administrator`.
 *
 * Whether an account without a password can set one by "forgot password" depends
 * on its providers. Show the server's message, or use this value; do not add
 * advice of your own.
 */
export type FirstPasswordKind =
  | 'reset_mail'
  | 'verify_email_first'
  | 'administrator'
  // eslint-disable-next-line @typescript-eslint/ban-types
  | (string & {});

/** `list_my_provider_links`'s answer (`MyFederationLinksResponse`). */
export interface MyProviderLinks {
  /** The caller's links. */
  links: LinkedProvider[];
  /** The providers effective for the caller's tenant. */
  providers: LinkableProvider[];
  /** How the account confirms a change (contract 1.75). `undefined` when the server did not say. */
  stepUp?: LinkStepUpKind;
  /** Only with `stepUp` `unavailable`: how the account can get a password. */
  firstPassword?: FirstPasswordKind;
  /**
   * Whether a provider manages the account (§38.1 rule 19). `listMyProviderLinks` always sets it;
   * `false` when an older server does not say. Then only an administrator can change the links, or
   * invite the person to add one: any other change is a `403` with `reasonCode`
   * `managed_by_provider`, whatever `stepUp` and `canStepUp` say. Leave the decision to the server.
   */
  managed?: boolean;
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
 * What confirms a change to the links (§38.1 rule 15): the caller's current
 * password, or the token of a step-up at a linked provider. The application
 * chooses; the SDK never picks, keeps or converts one. The content is not
 * readable and appears in no log or error.
 */
export class LinkProof {
  readonly #member: 'current_password' | 'step_up_token';
  readonly #value: Sensitive<string> | string;

  private constructor(member: 'current_password' | 'step_up_token', value: Sensitive<string> | string) {
    this.#member = member;
    this.#value = value;
  }

  /** The account's current password (a directory account: its directory password). */
  static password(currentPassword: Sensitive<string> | string): LinkProof {
    return new LinkProof('current_password', currentPassword);
  }

  /** The `stepUpToken` of `AxiamClient.completeProviderLinkStepUp`. Used once, valid five minutes. */
  static stepUpToken(token: Sensitive<string> | string): LinkProof {
    return new LinkProof('step_up_token', token);
  }

  /** @internal The one body member this proof is. Never pass it to a log. */
  toBodyMember(): Record<string, string> {
    return { [this.#member]: expose(this.#value) };
  }
}

/**
 * What the browser's return at a provider's own callback address names (§12.1 rule 12e). Give
 * both to the completion when your callback page is served at that address.
 */
export interface CallbackReturn {
  /** The id of the provider whose callback address the browser came back to. */
  callbackConfigId?: string;
  /** The `iss` parameter of that return, as it came (RFC 9207). */
  iss?: string;
}

/** `complete_provider_link_step_up`'s answer (`LinkStepUpResponse`). */
export interface ProviderLinkStepUp {
  /** Give it to {@link LinkProof.stepUpToken}. Used once, and belongs to this session. */
  stepUpToken: Sensitive<string>;
  /** Seconds until the token expires (five minutes on the server). */
  expiresInSecs: number;
}

/** `start_native_provider_link`'s answer (`StartNativeFederationLinkResponse`). */
export interface NativeProviderLinkStart {
  /** Pass it to `AxiamClient.linkProviderIdTokenWithProof` with the ID token. */
  state: string;
  /** The raw nonce, to pass beside `state`. Not for the provider. */
  nonce: Sensitive<string>;
  /** The lower-case SHA-256 hex of `nonce`: give this one to the provider's SDK. */
  nonceSha256: string;
  /** Seconds until the attempt expires (ten minutes on the server). */
  expiresInSecs: number;
}

/**
 * Who is about to be linked, all of it as the provider reported it
 * (`LinkOfferResponse`). It says nothing about the account, so do not conclude
 * that the account has a password (§38.1 rule 18).
 */
export interface ProviderLinkOffer {
  /** The provider's display name. */
  providerName: string;
  /** The provider's kind. */
  providerKind: ProviderKindName;
  /** The provider, as in the public provider list. */
  federationConfigId: string;
  /**
   * The account at the provider. **Show it, and `externalName`, before asking
   * for a password.** Without an `externalName` it is the provider's masked
   * subject.
   */
  externalAccount: string;
  /** The provider's name for the person, if it gave one. */
  externalName?: string;
  /** The address, to fill in on the sign-in page. */
  email: string;
  /** The organization to sign in to. */
  orgSlug: string;
  /** The tenant to sign in to; absent for the organization's own scope. */
  tenantSlug?: string;
  /** Seconds until the offer expires. */
  expiresInSecs: number;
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
  can_step_up?: boolean | null;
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
  step_up?: string | null;
  first_password?: string | null;
  managed?: boolean | null;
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
interface StepUpWire {
  step_up_token: string;
  expires_in_secs: number;
}
interface NativeStartWire {
  state: string;
  nonce: string;
  nonce_sha256: string;
  expires_in_secs: number;
}
interface OfferWire {
  provider_name: string;
  provider_kind: string;
  federation_config_id: string;
  external_account: string;
  external_name?: string | null;
  email: string;
  org_slug: string;
  tenant_slug?: string | null;
  expires_in_secs: number;
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/** `GET /api/v1/users/me/federation-links` (§38, row 1). */
export async function listMyProviderLinks(client: AxiamClient): Promise<MyProviderLinks> {
  client.ensureOpen();
  const wire = readable('listMyProviderLinks', await send<MyLinksWire>(client, 'listMyProviderLinks', { method: 'GET', url: LINKS }));
  const out: MyProviderLinks = {
    links: listOf<LinkedProviderWire>('listMyProviderLinks', wire.links).map(linkFromWire),
    providers: listOf<LinkableProviderWire>('listMyProviderLinks', wire.providers).map(providerFromWire),
    managed: wire.managed === true,
  };
  if (typeof wire.step_up === 'string') out.stepUp = wire.step_up;
  if (typeof wire.first_password === 'string') out.firstPassword = wire.first_password;
  return out;
}

/** `POST /api/v1/users/me/federation-links/start` (§38, row 1). */
export async function startProviderLink(
  client: AxiamClient,
  federationConfigId: string,
  redirectUri: string,
  currentPassword: Sensitive<string> | string,
  invitationToken?: Sensitive<string> | string,
  factorProof?: SecondFactorProof,
): Promise<ProviderLinkStart> {
  return startLink(client, 'startProviderLink', federationConfigId, redirectUri, LinkProof.password(currentPassword), invitationToken, factorProof);
}

/** `POST /api/v1/users/me/federation-links/start` with a proof of either kind (§38.1 rule 15). */
export async function startProviderLinkWithProof(
  client: AxiamClient,
  federationConfigId: string,
  redirectUri: string,
  proof: LinkProof,
  invitationToken?: Sensitive<string> | string,
  factorProof?: SecondFactorProof,
): Promise<ProviderLinkStart> {
  return startLink(client, 'startProviderLinkWithProof', federationConfigId, redirectUri, proof, invitationToken, factorProof);
}

async function startLink(
  client: AxiamClient,
  operation: string,
  federationConfigId: string,
  redirectUri: string,
  proof: LinkProof,
  invitationToken: Sensitive<string> | string | undefined,
  factorProof: SecondFactorProof | undefined,
): Promise<ProviderLinkStart> {
  client.ensureOpen();
  const body: Record<string, unknown> = {
    federation_config_id: federationConfigId,
    // §38.1 rule 11: verbatim — never normalised or validated here.
    redirect_uri: redirectUri,
    ...proof.toBodyMember(),
    ...factorMember(factorProof),
  };
  // §38.5 test 1: omitted, never `null`, when not given.
  if (invitationToken !== undefined) body.invitation_token = expose(invitationToken);
  return startFromWire(operation, await send<StartWire>(client, operation, {
    method: 'POST',
    url: LINK_START,
    data: body,
    // §38.1 rule 10: the response sets the browser-binding cookie; a browser
    // must accept it (and send it back on `complete`).
    withCredentials: true,
    [NO_REFRESH_REPLAY]: true,
  }));
}

/** `POST /api/v1/users/me/federation-links/step-up/start` (§38.1 rule 14). */
export async function startProviderLinkStepUp(
  client: AxiamClient,
  linkId: string,
  redirectUri: string,
): Promise<ProviderLinkStart> {
  client.ensureOpen();
  return startFromWire('startProviderLinkStepUp', await send<StartWire>(client, 'startProviderLinkStepUp', {
    method: 'POST',
    url: STEP_UP_START,
    data: { link_id: linkId, redirect_uri: redirectUri },
    withCredentials: true,
    [NO_REFRESH_REPLAY]: true,
  }));
}

/** `POST /api/v1/users/me/federation-links/step-up/complete` (§38.1 rule 14). */
export async function completeProviderLinkStepUp(
  client: AxiamClient,
  state: string,
  code: Sensitive<string> | string,
  callback?: CallbackReturn,
): Promise<ProviderLinkStepUp> {
  client.ensureOpen();
  const wire = await send<StepUpWire>(client, 'completeProviderLinkStepUp', {
    method: 'POST',
    url: STEP_UP_COMPLETE,
    data: { state, code: expose(code), ...callbackMembers(callback) },
    withCredentials: true,
    [NO_REFRESH_REPLAY]: true,
  });
  readable('completeProviderLinkStepUp', wire, ['step_up_token'], ['expires_in_secs']);
  return { stepUpToken: new Sensitive(wire.step_up_token), expiresInSecs: wire.expires_in_secs };
}

/** `POST /api/v1/users/me/federation-links/complete` (§38, row 1). */
export async function completeProviderLink(
  client: AxiamClient,
  state: string,
  code: Sensitive<string> | string,
  callback?: CallbackReturn,
): Promise<ProviderLinkResult> {
  client.ensureOpen();
  const wire = await send<ResultWire>(client, 'completeProviderLink', {
    method: 'POST',
    url: LINK_COMPLETE,
    data: { state, code: expose(code), ...callbackMembers(callback) },
    // §38.1 rule 10: refused `401` without the cookie `start` set.
    withCredentials: true,
  });
  return resultFromWire('completeProviderLink', wire);
}

/** `DELETE /api/v1/users/me/federation-links/{link_id}` with a JSON body (§38, row 1). */
export async function unlinkProvider(
  client: AxiamClient,
  linkId: string,
  currentPassword: Sensitive<string> | string,
  factorProof?: SecondFactorProof,
): Promise<void> {
  return unlink(client, 'unlinkProvider', linkId, LinkProof.password(currentPassword), factorProof);
}

/** `DELETE /api/v1/users/me/federation-links/{link_id}` with a proof of either kind (§38.1 rule 15). */
export async function unlinkProviderWithProof(
  client: AxiamClient, linkId: string, proof: LinkProof,
  factorProof?: SecondFactorProof,
): Promise<void> {
  return unlink(client, 'unlinkProviderWithProof', linkId, proof, factorProof);
}

async function unlink(
  client: AxiamClient, operation: string, linkId: string, proof: LinkProof,
  factorProof: SecondFactorProof | undefined,
): Promise<void> {
  client.ensureOpen();
  await send<void>(client, operation, {
    method: 'DELETE',
    url: `${LINKS}/${uuidSegment(linkId, 'linkId', operation)}`,
    data: { ...proof.toBodyMember(), ...factorMember(factorProof) },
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
  factorProof?: SecondFactorProof,
): Promise<ProviderLinkResult> {
  return linkIdToken(client, 'linkProviderIdToken', provider, idToken, nonce, LinkProof.password(currentPassword), undefined, factorProof);
}

/** `POST /api/v1/users/me/federation-links/native/start` (§38.1 rule 16). */
export async function startNativeProviderLink(client: AxiamClient, provider: string): Promise<NativeProviderLinkStart> {
  client.ensureOpen();
  const wire = await send<NativeStartWire>(client, 'startNativeProviderLink', {
    method: 'POST',
    url: LINK_NATIVE_START,
    data: { provider },
    [NO_REFRESH_REPLAY]: true,
  });
  readable('startNativeProviderLink', wire, ['state', 'nonce', 'nonce_sha256'], ['expires_in_secs']);
  return {
    state: wire.state,
    nonce: new Sensitive(wire.nonce),
    nonceSha256: wire.nonce_sha256,
    expiresInSecs: wire.expires_in_secs,
  };
}

/** `POST /api/v1/users/me/federation-links/native` with a proof of either kind (§38.1 rules 15 and 16). */
export async function linkProviderIdTokenWithProof(
  client: AxiamClient,
  provider: string,
  idToken: Sensitive<string> | string,
  nonce: RawProviderNonce,
  proof: LinkProof,
  state?: string,
  factorProof?: SecondFactorProof,
): Promise<ProviderLinkResult> {
  return linkIdToken(client, 'linkProviderIdTokenWithProof', provider, idToken, nonce, proof, state, factorProof);
}

async function linkIdToken(
  client: AxiamClient,
  operation: string,
  provider: string,
  idToken: Sensitive<string> | string,
  nonce: RawProviderNonce,
  proof: LinkProof,
  state?: string,
  factorProof?: SecondFactorProof,
): Promise<ProviderLinkResult> {
  client.ensureOpen();
  const wire = await send<ResultWire>(client, operation, {
    method: 'POST',
    url: LINK_NATIVE,
    data: {
      // Verbatim, as §37.2 rule 2 sends it: a UUID or the `provider_slug`.
      provider,
      id_token: expose(idToken),
      // The RAW nonce, byte for byte (§38.4, §37.2 rule 3) — never hashed here.
      nonce: expose(rawNonce(nonce)),
      ...proof.toBodyMember(),
      ...(state === undefined ? {} : { state }),
      ...factorMember(factorProof),
    },
    [NO_REFRESH_REPLAY]: true,
  });
  return resultFromWire(operation, wire);
}

/** `POST /api/v1/auth/federation/link-offer` (§38.1 rule 17). Needs no session. */
export async function getProviderLinkOffer(
  client: AxiamClient,
  offer: Sensitive<string> | string,
): Promise<ProviderLinkOffer> {
  client.ensureOpen();
  const wire = await send<OfferWire>(client, 'getProviderLinkOffer', {
    method: 'POST',
    url: OFFER,
    data: { offer: expose(offer) },
    // The cookie of the provider sign-in, as on `complete`.
    withCredentials: true,
    [NO_REFRESH_REPLAY]: true,
  });
  readable(
    'getProviderLinkOffer',
    wire,
    ['provider_name', 'provider_kind', 'federation_config_id', 'external_account', 'email', 'org_slug'],
    ['expires_in_secs'],
  );
  const out: ProviderLinkOffer = {
    providerName: wire.provider_name,
    providerKind: wire.provider_kind,
    federationConfigId: wire.federation_config_id,
    externalAccount: wire.external_account,
    email: wire.email,
    orgSlug: wire.org_slug,
    expiresInSecs: wire.expires_in_secs,
  };
  if (typeof wire.external_name === 'string') out.externalName = wire.external_name;
  if (typeof wire.tenant_slug === 'string') out.tenantSlug = wire.tenant_slug;
  return out;
}

/** `POST /api/v1/auth/federation/link-offer/decline` (§38.1 rule 17). Needs no session. */
export async function declineProviderLinkOffer(client: AxiamClient, offer: Sensitive<string> | string): Promise<void> {
  client.ensureOpen();
  await send<void>(client, 'declineProviderLinkOffer', {
    method: 'POST',
    url: OFFER_DECLINE,
    data: { offer: expose(offer) },
    withCredentials: true,
    [NO_REFRESH_REPLAY]: true,
  });
}

/** `POST /api/v1/users/me/federation-links/offer/complete` (§38.1 rule 17). */
export async function acceptProviderLinkOffer(
  client: AxiamClient,
  offer: Sensitive<string> | string,
  proof?: LinkProof,
  factorProof?: SecondFactorProof,
): Promise<ProviderLinkResult> {
  client.ensureOpen();
  const wire = await send<ResultWire>(client, 'acceptProviderLinkOffer', {
    method: 'POST',
    url: OFFER_COMPLETE,
    data: { offer: expose(offer), ...proof?.toBodyMember(), ...factorMember(factorProof) },
    withCredentials: true,
    [NO_REFRESH_REPLAY]: true,
  });
  return resultFromWire('acceptProviderLinkOffer', wire);
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

function factorMember(factorProof: SecondFactorProof | undefined): Record<string, unknown> {
  return factorProof === undefined ? {} : { factor_proof: factorProof.toWire() };
}

/** @internal §12.1 rule 12e: passed through unchanged, omitted when not given. */
export function callbackMembers(callback: CallbackReturn = {}): Record<string, string> {
  return {
    ...(callback.callbackConfigId === undefined ? {} : { callback_config_id: callback.callbackConfigId }),
    ...(callback.iss === undefined ? {} : { iss: callback.iss }),
  };
}

function expose(value: Sensitive<string> | string): string {
  return typeof value === 'string' ? value : value.expose();
}

function rawNonce(nonce: RawProviderNonce): Sensitive<string> | string {
  if (typeof nonce === 'string' || nonce instanceof Sensitive) return nonce;
  return nonce.raw;
}

/**
 * `wire`, if it is an object with these text and number members. A `200` of something in front of
 * the server is not an answer; the error does not carry it.
 */
function readable<T extends object>(
  operation: string,
  wire: T,
  texts: readonly (keyof T)[] = [],
  numbers: readonly (keyof T)[] = [],
): T {
  if (
    typeof wire !== 'object' ||
    wire === null ||
    Array.isArray(wire) ||
    texts.some((name) => typeof wire[name] !== 'string') ||
    numbers.some((name) => typeof wire[name] !== 'number')
  ) {
    throw new NetworkError(`${operation}: the server's answer could not be read`);
  }
  return wire;
}

/** A list of objects; empty when the member is absent. */
function listOf<T extends object>(operation: string, wire: T[] | null | undefined): T[] {
  if (wire !== undefined && wire !== null && !Array.isArray(wire)) {
    throw new NetworkError(`${operation}: the server's answer could not be read`);
  }
  return (wire ?? []).map((item) => readable(operation, item));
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
  if (typeof w.can_step_up === 'boolean') out.canStepUp = w.can_step_up;
  return out;
}

function startFromWire(operation: string, w: StartWire): ProviderLinkStart {
  readable(operation, w, ['authorize_url', 'state'], ['expires_in_secs']);
  return { authorizeUrl: w.authorize_url, state: w.state, expiresInSecs: w.expires_in_secs };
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

function resultFromWire(operation: string, w: ResultWire): ProviderLinkResult {
  readable(operation, readable(operation, w).link, ['id', 'federation_config_id', 'provider_name', 'provider_kind', 'external_account', 'created_at']);
  return { link: linkFromWire(w.link), alreadyLinked: w.already_linked === true };
}

/**
 * Issue one request — exactly one (§38.1 rule 12): no §16 retry on any
 * status, a transport failure included, and every one but the list and the
 * released `complete` is marked so the §9 guard does not replay it after a
 * `401` either (`complete` carries a `state`, which has the same effect).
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
  const details = errorDetailsFromBody(body);
  if (status === 404) return new NotFoundError(operation, message, details);
  if (status === 409) return new ConflictError(operation, message, details.reasonCode, details);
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
