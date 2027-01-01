// `manifest_grants` — CONTRACT.md §27.6.1 item 5: drift of a grant's effect and scopes.

import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';

import type { ManagementManifest } from '../../src/management/manifest/spec.js';
import { BASE_URL, managementClient, mockServer } from '../managementSupport.js';
import { group, type Vector } from './vectors.js';

const { role_id, permission_id, scopes, cases } = group('manifest_grants');
const RESOURCE = '11111111-1111-4111-8111-111111111111';

const manifest = (stated: Vector): ManagementManifest => ({
  resources: [
    {
      key: 'doc',
      name: 'doc',
      resourceType: 'document',
      scopes: Object.keys(scopes).map((key) => ({ key, name: key, description: key })),
    },
  ],
  permissions: [{ key: 'p', action: 'read', description: 'Read' }],
  roles: [{ key: 'r', name: 'reader', description: 'Reader', grants: [{ permission: 'p', ...stated }] }],
});

/** Mounts a tenant that already holds everything the manifest states, and records every write. */
function serve(vector: Vector): Vector[] {
  const writes: Vector[] = [];
  const page = (items: unknown[]) => HttpResponse.json({ items, total: items.length, offset: 0, limit: 200 });
  const permission = { id: permission_id, action: 'read', description: 'Read' };
  const held = vector.held
    ? [{ permission, effect: vector.held.effect, scope_ids: vector.held.scope_ids, scopes: [] }]
    : [];
  const answers = [...vector.requests];
  const write = async ({ request }: { request: Request }) => {
    const text = await request.text();
    const next = answers.shift();
    writes.push({
      method: request.method,
      path: new URL(request.url).pathname,
      ...(text ? { body: JSON.parse(text) } : {}),
    });
    if (!next) return new HttpResponse(null, { status: 500 });
    return next.answer === 204
      ? new HttpResponse(null, { status: 204 })
      : HttpResponse.json({ error: next.answer === 404 ? 'not_found' : 'forbidden' }, { status: next.answer });
  };
  const url = (path: string) => `${BASE_URL}/api/v1${path}`;
  mockServer().use(
    http.get(url('/resources'), () =>
      page([{ id: RESOURCE, name: 'doc', resource_type: 'document', metadata: {} }]),
    ),
    http.get(url('/resources/:id/scopes'), () =>
      HttpResponse.json(Object.entries(scopes).map(([name, id]) => ({ id, name, description: name }))),
    ),
    http.get(url('/permissions'), () => page([permission])),
    http.get(url('/roles'), () =>
      page([{ id: role_id, name: 'reader', description: 'Reader', is_global: false }]),
    ),
    http.get(url('/groups'), () => page([])),
    http.get(url('/users'), () => page([])),
    http.get(url('/roles/:id/permissions'), () => HttpResponse.json(held)),
    http.get(url('/roles/:id/users'), () => HttpResponse.json([])),
    http.get(url('/roles/:id/groups'), () => HttpResponse.json([])),
    http.post(url('/roles/:id/permissions'), write),
    http.delete(url('/roles/:id/permissions/:permission'), write),
  );
  return writes;
}

/** A request as the group's note compares it: `scope_ids` as a set, an omitted effect is allow. */
function normal(request: Vector): Vector {
  const body = request.body && {
    permission_id: request.body.permission_id,
    effect: request.body.effect ?? 'allow',
    scope_ids: [...(request.body.scope_ids ?? [])].sort(),
  };
  return { method: request.method, path: request.path, body };
}

describe('conformance: manifest_grants', () => {
  it.each(cases as Vector[])('$name', async (vector) => {
    const writes = serve(vector);
    const client = managementClient();
    const plan = await client.manifest.plan(manifest(vector.stated));
    const action = plan.actions.find((a) => a.target === 'role-grant')!;
    const changes: Record<string, string> = { NoChange: 'no-change', Create: 'create', Update: 'update' };
    expect(changes).toHaveProperty(vector.plan);
    expect(action.change).toBe(changes[vector.plan]);
    expect(writes).toEqual([]);

    const report = await client.manifest.apply(manifest(vector.stated));
    expect(writes.map(normal)).toEqual(vector.requests.map(normal));

    const outcome = report.steps.find((s) => s.action.target === 'role-grant')!.outcome;
    const failed = vector.requests.some((r: Vector) => r.answer !== 204 && !(r.method === 'DELETE' && r.answer === 404));
    expect(outcome.status === 'failed').toBe(failed);
    expect(['held', 'stated', 'neither']).toContain(vector.role_holds);
    expect(outcome.status === 'failed' && outcome.holdsNeither === true).toBe(vector.role_holds === 'neither');
  });
});
