// `second_factor` — CONTRACT.md §2, §5.2 rule 4: which `403` is `SecondFactorRequired`.

import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';

import { AuthError, AuthzError, SecondFactorProof, SecondFactorRequired } from '../../src/rest/index.js';
import { BASE_URL, managementClient, mockServer } from '../managementSupport.js';
import { expectation, group, type Vector } from './vectors.js';

const TYPES = { SecondFactorRequired, AuthzError, AuthError };

describe('conformance: second_factor', () => {
  it.each(group('second_factor').cases as Vector[])('$name', async (vector) => {
    let requests = 0;
    mockServer().use(
      http.post(`${BASE_URL}/api/v1/auth/mfa/confirm`, () => {
        requests += 1;
        return HttpResponse.json(vector.body, { status: vector.status });
      }),
    );
    const client = managementClient();
    const expected = expectation(vector.expect, Object.keys(TYPES)) as keyof typeof TYPES;

    const error = await client.mfaConfirm('123456', 'current').catch((e: unknown) => e);

    expect((error as Error).constructor).toBe(TYPES[expected]);
    expect(requests).toBe(1);
    expect(client.session.authenticated).toBe(true);
  });

  it('sends each form of factor_proof, and neither member when not given', async () => {
    const bodies: unknown[] = [];
    mockServer().use(
      http.post(`${BASE_URL}/api/v1/auth/mfa/confirm`, async ({ request }) => {
        bodies.push(await request.json());
        return HttpResponse.json({ mfa_enabled: true });
      }),
    );
    const client = managementClient();
    await client.mfaConfirm('1', 'pw', { factorProof: SecondFactorProof.totp('222222') });
    await client.mfaConfirm('1', undefined, {
      stepUpToken: 'sut',
      factorProof: SecondFactorProof.passkey('st', '{"id":"cred"}'),
    });
    await client.mfaConfirm('1');
    expect(bodies).toEqual([
      { totp_code: '1', current_password: 'pw', factor_proof: { totp_code: '222222' } },
      { totp_code: '1', step_up_token: 'sut', factor_proof: { state_token: 'st', response: { id: 'cred' } } },
      { totp_code: '1' },
    ]);
  });
});

describe('conformance: second_factor on webauthnRegisterFinish', () => {
  it('raises SecondFactorRequired there too', async () => {
    mockServer().use(
      http.post(`${BASE_URL}/api/v1/auth/webauthn/register/finish`, () =>
        HttpResponse.json(
          { error: 'step_up_required', reason_code: 'second_factor', message: 'confirm' },
          { status: 403 },
        ),
      ),
    );
    await expect(managementClient().webauthnRegisterFinish('st', 'key', '{}')).rejects.toBeInstanceOf(
      SecondFactorRequired,
    );
  });
});
