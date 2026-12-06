// CONTRACT.md §34.15 (contract 1.71) — ECDSA P-384 and P-521 keys.
//
// `KeyAlgorithm` gained `"EcdsaP384"` and `"EcdsaP521"`. Clause (b): it
// decodes as an open enumeration (§27.13 rule 2, extended from
// `CertificateType`), so one certificate with a value this SDK does not list
// does not fail the response, and its text reaches the caller as itself.
// Clause (c): the request builders accept the new values and send them as
// given. Clause (f) asks for exactly these tests.

import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';

import type { KeyAlgorithm } from '../../src/management/models.js';
import { BASE_URL, EXAMPLE_ID, ORG_ID, TENANT_ID, managementClient, mockServer } from '../managementSupport.js';

const NOW = '2026-12-06T00:00:00Z';
const page = (items: unknown[]) => ({ items, total: items.length, offset: 0, limit: 200 });

const certificateJson = (keyAlgorithm: string) => ({
  id: EXAMPLE_ID,
  tenant_id: TENANT_ID,
  cert_type: 'Device',
  issuer_ca_id: EXAMPLE_ID,
  subject: 'CN=device-001',
  fingerprint: 'aa:bb',
  public_cert_pem: 'PEM',
  metadata: {},
  not_before: NOW,
  not_after: NOW,
  created_at: NOW,
  key_algorithm: keyAlgorithm,
  status: 'Active',
});

const caCertificateJson = (keyAlgorithm: string) => ({
  id: EXAMPLE_ID,
  organization_id: ORG_ID,
  subject: 'CN=AXIAM Test CA',
  fingerprint: 'aa:bb',
  public_cert_pem: 'PEM',
  not_before: NOW,
  not_after: NOW,
  created_at: NOW,
  key_algorithm: keyAlgorithm,
  status: 'Active',
});

const VALUES = ['EcdsaP384', 'EcdsaP521', 'MlDsa65'];

describe('§34.15 (b)/(f) — key_algorithm decodes as an open enum', () => {
  it('a certificate listing with P-384, P-521 and an unknown value decodes whole', async () => {
    await mockServer().use(
      http.get(`${BASE_URL}/api/v1/certificates`, () =>
        HttpResponse.json(page(VALUES.map(certificateJson))),
      ),
    );
    const listed = await managementClient().certificates.list();
    expect(listed.items.map((c) => c.key_algorithm)).toEqual(VALUES);
  });

  it.each(VALUES)('a single certificate with %s decodes, keeping the value', async (value) => {
    await mockServer().use(
      http.get(`${BASE_URL}/api/v1/certificates/${EXAMPLE_ID}`, () =>
        HttpResponse.json(certificateJson(value)),
      ),
    );
    const cert = await managementClient().certificates.get(EXAMPLE_ID);
    expect(cert.key_algorithm).toBe(value);
  });

  it('a CA certificate listing with P-384, P-521 and an unknown value decodes whole', async () => {
    await mockServer().use(
      http.get(`${BASE_URL}/api/v1/organizations/${ORG_ID}/ca-certificates`, () =>
        HttpResponse.json(page(VALUES.map(caCertificateJson))),
      ),
    );
    const listed = await managementClient().caCertificates.list();
    expect(listed.items.map((c) => c.key_algorithm)).toEqual(VALUES);
  });

  it('a generated certificate carrying EcdsaP521 decodes', async () => {
    await mockServer().use(
      http.post(`${BASE_URL}/api/v1/certificates`, () =>
        HttpResponse.json({ ...certificateJson('EcdsaP521'), private_key_pem: 'PEM' }, { status: 201 }),
      ),
    );
    const generated = await managementClient().certificates.generate({
      cert_type: 'Device',
      issuer_ca_id: EXAMPLE_ID,
      key_algorithm: 'EcdsaP521',
      subject: 'device-001',
      validity_days: 90,
    });
    expect(generated.key_algorithm).toBe('EcdsaP521');
  });
});

describe('§34.15 (c) — the request builders accept the new values', () => {
  it.each(['EcdsaP384', 'EcdsaP521'] satisfies KeyAlgorithm[])(
    'certificates.generate sends key_algorithm %s as given',
    async (value) => {
      let sent: Record<string, unknown> | undefined;
      await mockServer().use(
        http.post(`${BASE_URL}/api/v1/certificates`, async ({ request }) => {
          sent = (await request.json()) as Record<string, unknown>;
          return HttpResponse.json({ ...certificateJson(value), private_key_pem: 'PEM' }, { status: 201 });
        }),
      );
      await managementClient().certificates.generate({
        cert_type: 'Server',
        issuer_ca_id: EXAMPLE_ID,
        key_algorithm: value,
        subject: 'api.lakeside.internal',
        subject_alt_names: [{ dns: 'api.lakeside.internal' }],
        validity_days: 90,
      });
      expect(sent?.key_algorithm).toBe(value);
    },
  );

  it.each(['EcdsaP384', 'EcdsaP521'] satisfies KeyAlgorithm[])(
    'ca_certificates.generate sends key_algorithm %s as given',
    async (value) => {
      let sent: Record<string, unknown> | undefined;
      await mockServer().use(
        http.post(`${BASE_URL}/api/v1/organizations/${ORG_ID}/ca-certificates`, async ({ request }) => {
          sent = (await request.json()) as Record<string, unknown>;
          return HttpResponse.json({ ...caCertificateJson(value), private_key_pem: 'PEM' }, { status: 201 });
        }),
      );
      await managementClient().caCertificates.generate({
        subject: 'CN=AXIAM Test CA',
        key_algorithm: value,
        validity_days: 365,
      });
      expect(sent?.key_algorithm).toBe(value);
    },
  );
});
