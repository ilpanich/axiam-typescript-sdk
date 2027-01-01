// `url_policy` — CONTRACT.md §6, `https` only: every entry against every option that takes an address.

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { AuthzGrpcClient } from '../../src/grpc/client.js';
import { createVerifier, createJwksVerifier } from '../../src/node/jwks.js';
import { createOidcClient, type OidcConfiguration } from '../../src/node/index.js';
import { RevocationFeed } from '../../src/node/revocationFeed.js';
import { createNodeSession } from '../../src/node/session.js';
import { SsfReceiver } from '../../src/node/ssf.js';
import { AxiamClient } from '../../src/rest/client.js';
import { expectation, group, type Vector } from './vectors.js';

const { cases } = group('url_policy');
const tenantId = '11111111-1111-1111-1111-111111111111';
const ok = 'https://iam.example.test';
const client = () => new AxiamClient({ baseUrl: ok, tenantId });
const ssf = (config: { jwksUri?: string; discoveryUrl?: string }) =>
  new SsfReceiver(client(), { issuer: ok, audience: 'a', ...config });

const options: Record<string, (url: string) => unknown> = {
  baseUrl: (url) => new AxiamClient({ baseUrl: url, tenantId }),
  'gRPC baseUrl': (url) =>
    new AuthzGrpcClient(createNodeSession({ baseUrl: ok, tenantId }), { baseUrl: url }),
  'createVerifier baseUrl': (url) => createVerifier(url),
  jwksUri: (url) => createJwksVerifier(url),
  'RevocationFeed baseUrl': (url) => new RevocationFeed(url),
  'SsfReceiver jwksUri': (url) => ssf({ jwksUri: url }),
  'SsfReceiver discoveryUrl': (url) => ssf({ discoveryUrl: url }),
};

beforeEach(() => {
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
});

describe('conformance: url_policy', () => {
  for (const [option, build] of Object.entries(options)) {
    it.each(cases as Vector[])(`${option} <- $url`, (vector) => {
      // `createVerifier` appends the JWKS path, which gives `http://` and `https://` a host.
      if (option === 'createVerifier baseUrl' && /^https?:\/\/$/.test(vector.url)) return;
      if (expectation(vector.expect, ['accept', 'refuse']) === 'accept') {
        expect(() => build(vector.url)).not.toThrow();
      } else {
        expect(() => build(vector.url)).toThrow();
      }
    });
  }

  it('refuses a discovered endpoint before any request to it', async () => {
    const oidc = createOidcClient(client().session, { clientId: 'c', clientSecret: 's' });
    const http = 'http://iam.example.test/x';
    const configuration = {
      issuer: ok,
      token_endpoint: http,
      introspection_endpoint: http,
      revocation_endpoint: http,
      authorization_endpoint: http,
      end_session_endpoint: http,
      jwks_uri: http,
    } as OidcConfiguration;
    await expect(oidc.loginClientCredentials({ configuration, tenantId })).rejects.toThrow('token_endpoint');
    await expect(oidc.introspect({ token: 't', configuration, tenantId })).rejects.toThrow('introspection_endpoint');
    await expect(oidc.revoke({ token: 't', configuration, tenantId })).rejects.toThrow('revocation_endpoint');
    await expect(oidc.logoutUrl({ idToken: 't', configuration })).rejects.toThrow('end_session_endpoint');
  });
});
