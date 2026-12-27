// Contract 1.75 (§27.17) — the management side: revoking an initial access
// token, and the members a server up to AXIAM 1.7.1 does not send.

import { afterEach, describe, expect, it } from 'vitest';

import { AuthzError } from '../../src/core/index.js';
import { Sensitive } from '../../src/core/sensitive.js';
import { TENANT_ID, capture, managementClient, mockServer } from '../managementSupport.js';
import { freshId, freshSecret } from '../redaction.js';

const CONFIGS = '/api/v1/federation-configs';
const TOKENS = '/api/v1/oauth2-clients/registration-tokens';

afterEach(() => mockServer().resetHandlers());

/** A `FederationConfigResponse` as AXIAM 1.7.1 sends it. */
function configOf171(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: freshId(),
    tenant_id: TENANT_ID,
    provider: 'okta',
    protocol: 'OidcConnect',
    client_id: 'axiam',
    attribute_map: {},
    enabled: true,
    token_exchange: {
      accepted_audiences: ['api'],
      enabled: true,
      max_token_age_secs: 300,
      scope_map: {},
      subject_mapping: 'email',
    },
    provider_kind: 'generic_oidc',
    allow_tenant_inheritance: false,
    allow_sha1_signatures: false,
    native_login: { enabled: false, client_ids: [] },
    scopes: [],
    effective_scopes: [],
    allowed_issuer_tenants: [],
    allowed_algorithms: [],
    mints_client_secret: false,
    pkce_required: true,
    has_bundled_mark: false,
    created_at: '2026-10-05T00:00:00Z',
    updated_at: '2026-10-05T00:00:00Z',
    ...extra,
  };
}

describe('§27.17 (p) — federation configurations of a server up to 1.7.1', () => {
  it('decode manages_accounts, allowed_client_ids and single_use to their defaults, everywhere', async () => {
    const server = mockServer();
    const body = configOf171();
    const id = body.id as string;
    capture(server, 'GET', CONFIGS, 200, { items: [body], total: 1, offset: 0, limit: 50 });
    capture(server, 'GET', `${CONFIGS}/${id}`, 200, body);
    capture(server, 'PUT', `${CONFIGS}/${id}`, 200, body);
    capture(server, 'POST', CONFIGS, 201, body);
    const federation = managementClient().federation;

    const reads = [
      ...(await federation.listConfigs()).items,
      await federation.getConfig(id),
      await federation.updateConfig(id, {}),
      await federation.createConfig({
        client_id: 'axiam',
        client_secret: new Sensitive(freshSecret()),
        protocol: 'OidcConnect',
        provider: 'okta',
      }),
    ];
    expect(reads).toHaveLength(4);
    for (const config of reads) {
      expect(config.manages_accounts).toBe(false);
      expect(config.token_exchange).toEqual({
        accepted_audiences: ['api'],
        enabled: true,
        max_token_age_secs: 300,
        scope_map: {},
        subject_mapping: 'email',
        allowed_client_ids: [],
        single_use: false,
      });
    }
  });

  it('keeps what a newer server sends', async () => {
    const server = mockServer();
    const legacy = configOf171();
    const id = legacy.id as string;
    capture(server, 'GET', `${CONFIGS}/${id}`, 200, {
      ...legacy,
      manages_accounts: true,
      token_exchange: {
        ...(legacy.token_exchange as Record<string, unknown>),
        allowed_client_ids: ['gateway'],
        single_use: true,
      },
    });
    const config = await managementClient().federation.getConfig(id);
    expect(config.manages_accounts).toBe(true);
    expect(config.token_exchange.allowed_client_ids).toEqual(['gateway']);
    expect(config.token_exchange.single_use).toBe(true);
  });

  it('sends manages_accounts only when it is set', async () => {
    const server = mockServer();
    const body = configOf171();
    const id = body.id as string;
    const seen = capture(server, 'PUT', `${CONFIGS}/${id}`, 200, body);
    const federation = managementClient().federation;
    await federation.updateConfig(id, { manages_accounts: true });
    await federation.updateConfig(id, { enabled: false });
    expect(seen.map((r) => r.json)).toEqual([{ manages_accounts: true }, { enabled: false }]);
  });
});

describe('§27.1 — oauth2_clients.revoke_registration_token', () => {
  it('sends one DELETE without a body, and answers nothing', async () => {
    const id = freshId();
    const seen = capture(mockServer(), 'DELETE', `${TOKENS}/${id}`, 204);
    await expect(managementClient().oauth2Clients.revokeRegistrationToken(id)).resolves.toBeUndefined();
    expect(seen.map((r) => r.text)).toEqual(['']);
  });

  it.each([
    [404, 'NotFoundError'],
    [409, 'ConflictError'],
  ])('reports a %i as %s, sent once', async (status, name) => {
    const id = freshId();
    const seen = capture(mockServer(), 'DELETE', `${TOKENS}/${id}`, status, { error: 'x', message: 'y' });
    const failure = await managementClient()
      .oauth2Clients.revokeRegistrationToken(id)
      .catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(AuthzError);
    expect((failure as Error).name).toBe(name);
    expect(seen).toHaveLength(1);
  });

  it('lists revoked_at, null for a token nobody revoked', async () => {
    const item = (revoked_at: string | null): Record<string, unknown> => ({
      id: freshId(),
      created_at: '2026-10-05T00:00:00Z',
      created_by: freshId(),
      expires_at: '2026-10-06T00:00:00Z',
      revoked_at,
    });
    const when = '2026-10-05T12:00:00Z';
    capture(mockServer(), 'GET', TOKENS, 200, [item(when), item(null)]);
    const tokens = await managementClient().oauth2Clients.listRegistrationTokens();
    expect(tokens.map((t) => t.revoked_at)).toEqual([when, null]);
  });
});
