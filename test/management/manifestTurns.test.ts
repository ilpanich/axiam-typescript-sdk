// CONTRACT.md §27.6.1, "Two runs on one client": `plan` and `apply` of one client wait for each other.

import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { EXAMPLE_ID, BASE_URL, managementClient, mockServer } from '../managementSupport.js';

const server = mockServer();
const EMPTY_PAGE = { items: [], total: 0, offset: 0, limit: 200 };
const manifest = { permissions: [{ key: 'read', action: 'document:read', description: 'Read' }] };

/** The routes of a one-permission manifest, recording every request; `fail` answers the first write. */
function mockTenant(failFirstWrite = false): string[] {
  const seen: string[] = [];
  const stored: object[] = [];
  let failed = !failFirstWrite;
  for (const route of ['resources', 'roles', 'groups', 'users']) {
    server.use(http.get(`${BASE_URL}/api/v1/${route}`, () => HttpResponse.json(EMPTY_PAGE)));
  }
  server.use(
    http.get(`${BASE_URL}/api/v1/permissions`, () => {
      seen.push('read');
      return HttpResponse.json({ ...EMPTY_PAGE, items: stored, total: stored.length });
    }),
    http.post(`${BASE_URL}/api/v1/permissions`, async () => {
      seen.push('write');
      await new Promise((done) => setTimeout(done, 20));
      seen.push('written');
      if (!failed) {
        failed = true;
        return HttpResponse.json({ error: 'internal' }, { status: 500 });
      }
      const made = { id: EXAMPLE_ID, ...manifest.permissions[0], created_at: '2026-12-30T00:00:00Z' };
      stored.push(made);
      return HttpResponse.json(made, { status: 201 });
    }),
  );
  return seen;
}

describe('§27.6.1 two runs on one client', () => {
  it('a second apply, and a plan, start only after the running apply has ended', async () => {
    const seen = mockTenant();
    const client = managementClient();

    const [first, second, plan] = await Promise.all([
      client.manifest.apply(manifest),
      client.manifest.apply(manifest),
      client.manifest.plan(manifest),
    ]);

    expect(seen).toEqual(['read', 'write', 'written', 'read', 'read']);
    expect(first.steps.map((s) => s.outcome.status)).toEqual(['created']);
    expect(second.steps.map((s) => s.outcome.status)).not.toContain('created');
    expect(plan.actions.map((a) => a.change)).not.toContain('create');
  });

  it('a failed run does not block the next one', async () => {
    const seen = mockTenant(true);
    const client = managementClient();

    const [first, second] = await Promise.allSettled([
      client.manifest.apply(manifest),
      client.manifest.apply(manifest),
    ]);

    expect(first.status).toBe('fulfilled');
    expect(second.status).toBe('fulfilled');
    expect(seen).toEqual(['read', 'write', 'written', 'read', 'write', 'written']);
  });

  it('a run that rejects does not block the next one', async () => {
    const client = managementClient();
    const seen = mockTenant();
    server.use(
      http.get(`${BASE_URL}/api/v1/permissions`, () => HttpResponse.json({ error: 'internal' }, { status: 500 }), {
        once: true,
      }),
    );

    const [first, second] = await Promise.allSettled([
      client.manifest.apply(manifest),
      client.manifest.apply(manifest),
    ]);

    expect(first.status).toBe('rejected');
    expect(second.status).toBe('fulfilled');
    expect(seen).toContain('written');
  });
});
