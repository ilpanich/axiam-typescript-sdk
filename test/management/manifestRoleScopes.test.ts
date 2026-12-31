// CONTRACT.md §27.6.1 and §27.9 (contract 1.75, RS-1): one role on several scopes, for each
// subject kind the manifest binds.

import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import {
  changedCount,
  failure,
  isComplete,
  isConverged,
  type ManagementManifest,
  type RoleBinding,
} from '../../src/management/manifest/index.js';
import { NotFoundError } from '../../src/management/errors.js';
import { BASE_URL, TENANT_ID, managementClient, mockServer } from '../managementSupport.js';

const NOW = '2026-12-24T00:00:00Z';
const ROLE = '44444444-4444-4444-8444-444444444444';
const OTHER_ROLE = '44444444-4444-4444-8444-444444444445';
const SUBJECT = '55555555-5555-4555-8555-555555555555';
const A = '88888888-8888-4888-8888-88888888888a';
const B = '88888888-8888-4888-8888-88888888888b';
const T1 = 'aaaaaaaa-1111-4aaa-8aaa-aaaaaaaaaaaa';
const T2 = 'aaaaaaaa-2222-4aaa-8aaa-aaaaaaaaaaaa';

interface Row {
  resource_id?: string;
  inherit?: boolean;
  tenant_scope?: string[];
}

const base = { tenant_id: TENANT_ID, created_at: NOW, updated_at: NOW };
const SUBJECTS = {
  users: {
    field: 'user_id',
    member: 'user',
    path: 'users',
    record: {
      ...base,
      id: SUBJECT,
      username: 'ann',
      email: 'ann@example.com',
      email_verified: false,
      failed_login_attempts: 0,
      is_locked: false,
      metadata: {},
      mfa_enabled: false,
      status: 'Active',
    },
    manifest: (roles: RoleBinding[] | undefined) => ({
      users: [{ key: 'who', username: 'ann', email: 'ann@example.com', roles }],
    }),
  },
  groups: {
    field: 'group_id',
    member: 'group',
    path: 'groups',
    record: { ...base, id: SUBJECT, name: 'Staff', description: 'Staff', metadata: {} },
    manifest: (roles: RoleBinding[] | undefined) => ({
      groups: [{ key: 'who', name: 'Staff', description: 'Staff', roles }],
    }),
  },
  'service-accounts': {
    field: 'service_account_id',
    member: 'service_account',
    path: 'service-accounts',
    record: { ...base, id: SUBJECT, name: 'bot', client_id: 'c', status: 'Active', description: null },
    manifest: (roles: RoleBinding[] | undefined) => ({
      serviceAccounts: [{ key: 'who', name: 'bot', roles }],
    }),
  },
};

/** A tenant holding one subject and `rows` of its assignments, which assign and unassign change. */
function tenant(kind: keyof typeof SUBJECTS, rows: Row[], refuse: { assign?: number; unassign?: number; unassignBody?: string | null } = {}) {
  const server = mockServer();
  const subject = SUBJECTS[kind];
  const state = { rows: [...rows], log: [] as string[], bodies: [] as Array<Record<string, unknown>> };
  const page = (items: unknown[]) => HttpResponse.json({ items, total: items.length, offset: 0, limit: 200 });
  const resource = (id: string, name: string) => ({ ...base, id, name, resource_type: 'site', parent_id: null, metadata: {} });
  const role = (id: string, name: string) => ({ ...base, id, name, description: name, is_global: false });
  const listings: Record<string, unknown[]> = {
    resources: [resource(A, 'a'), resource(B, 'b')],
    permissions: [],
    roles: [role(ROLE, 'Concierge'), role(OTHER_ROLE, 'Other')],
    users: kind === 'users' ? [subject.record] : [],
    groups: kind === 'groups' ? [subject.record] : [],
    'service-accounts': kind === 'service-accounts' ? [subject.record] : [],
  };
  server.use(
    ...Object.entries(listings).map(([name, items]) => http.get(`${BASE_URL}/api/v1/${name}`, () => page(items))),
    http.get(`${BASE_URL}/api/v1/resources/:id/scopes`, () => HttpResponse.json([])),
    http.get(`${BASE_URL}/api/v1/groups/:id/members`, () => page([])),
    http.get(`${BASE_URL}/api/v1/roles/:id/permissions`, () => HttpResponse.json([])),
    ...Object.values(SUBJECTS).map((s) =>
      http.get(`${BASE_URL}/api/v1/roles/:id/${s.path}`, ({ params }) =>
        HttpResponse.json(
          s === subject && params.id === ROLE ? state.rows.map((r) => ({ ...r, [s.member]: s.record })) : [],
        ),
      ),
    ),
    http.post(`${BASE_URL}/api/v1/roles/:id/${subject.path}`, async ({ request }) => {
      const body = (await request.json()) as Record<string, unknown>;
      state.bodies.push(body);
      const scope = body.resource_id as string | undefined;
      state.log.push(`assign ${scope ?? 'tenant'}`);
      if (refuse.assign) return HttpResponse.json({ error: 'refused' }, { status: refuse.assign });
      state.rows.push({ ...(scope ? { resource_id: scope } : {}), inherit: body.inherit !== false });
      return new HttpResponse(null, { status: 204 });
    }),
    http.delete(`${BASE_URL}/api/v1/roles/:id/${subject.path}/:subject`, ({ request }) => {
      const scope = new URL(request.url).searchParams.get('resource_id') ?? undefined;
      state.log.push(`unassign ${scope ?? 'tenant'}`);
      if (refuse.unassignBody !== undefined) return new HttpResponse(refuse.unassignBody, { status: refuse.unassign });
      if (refuse.unassign) {
        const error = refuse.unassign === 404 ? 'not_found' : 'refused';
        return HttpResponse.json({ error }, { status: refuse.unassign });
      }
      state.rows = state.rows.filter((r) => r.resource_id !== scope);
      return new HttpResponse(null, { status: 204 });
    }),
  );
  return state;
}

function manifest(kind: keyof typeof SUBJECTS, roles: RoleBinding[] | undefined): ManagementManifest {
  return {
    resources: [
      { key: 'a', name: 'a', resourceType: 'site' },
      { key: 'b', name: 'b', resourceType: 'site' },
    ],
    roles: [{ key: 'c', name: 'Concierge', description: 'Concierge' }],
    ...SUBJECTS[kind].manifest(roles),
  };
}

const bindings = (plan: { actions: Array<{ target: string; change: string }> }) =>
  plan.actions.filter((x) => x.target.endsWith('-role')).map((x) => x.change);

const on = (key: string, inherit?: boolean): RoleBinding => ({
  role: 'c',
  resource: key,
  ...(inherit === undefined ? {} : { inherit }),
});

describe.each(Object.keys(SUBJECTS) as Array<keyof typeof SUBJECTS>)('one role on several scopes: %s', (kind) => {
  const api = () => managementClient().manifest;

  it('two resources and tenant-wide are three creates, then converged', async () => {
    const state = tenant(kind, []);
    const m = manifest(kind, [on('a'), on('b'), 'c']);
    expect(bindings(await api().plan(m))).toEqual(['create', 'create', 'create']);
    expect(isComplete(await api().apply(m))).toBe(true);
    expect(state.log).toEqual([`assign ${A}`, `assign ${B}`, 'assign tenant']);
    expect(isConverged(await api().plan(m))).toBe(true);
  });

  it('reads every row of the subject, not the first', async () => {
    tenant(kind, [{ resource_id: A }, { resource_id: B }]);
    expect(bindings(await api().plan(manifest(kind, [on('a'), on('b')])))).toEqual(['no-change', 'no-change']);
  });

  it('a move is a create and a remove, assigned first', async () => {
    const state = tenant(kind, [{ resource_id: A }]);
    const m = manifest(kind, [on('b')]);
    expect(bindings(await api().plan(m))).toEqual(['create', 'remove']);
    expect(state.log).toEqual([]);
    const report = await api().apply(m);
    expect(state.log).toEqual([`assign ${B}`, `unassign ${A}`]);
    expect(report.steps.at(-1)!.outcome.status).toBe('removed');
    expect(changedCount(report)).toBe(2);
    expect(isConverged(await api().plan(m))).toBe(true);
  });

  it('a refused assign leaves the old assignment: nothing is unassigned', async () => {
    const state = tenant(kind, [{ resource_id: A }], { assign: 403 });
    const report = await api().apply(manifest(kind, [on('b')]));
    expect(state.log).toEqual([`assign ${B}`]);
    expect(failure(report)).toBeDefined();
    expect(report.steps.at(-1)!.outcome.status).toBe('not-attempted');
  });

  it('a refused unassign stops there and says what remains', async () => {
    const state = tenant(kind, [{ resource_id: A }, {}], { unassign: 403 });
    const report = await api().apply(manifest(kind, [on('b')]));
    expect(state.log).toEqual([`assign ${B}`, 'unassign tenant']);
    expect(failure(report)!.message).toMatch(/role "c" tenant-wide remains/);
  });

  it('409 on a second scope is not answered by unassigning, and names the server version', async () => {
    const state = tenant(kind, [{ resource_id: A }], { assign: 409 });
    const report = await api().apply(manifest(kind, [on('b')]));
    expect(state.log).toEqual([`assign ${B}`]);
    expect(failure(report)!.message).toMatch(/needs AXIAM 1\.8\.0 or later/);
  });

  it('the list is complete: tenant-wide is removed first, and other roles are left alone', async () => {
    const state = tenant(kind, [{ resource_id: A }, { resource_id: B }, {}]);
    const m = manifest(kind, [on('b')]);
    expect(bindings(await api().plan(m))).toEqual(['no-change', 'remove', 'remove']);
    await api().apply(m);
    expect(state.log).toEqual(['unassign tenant', `unassign ${A}`]);
  });

  it.each([[undefined], [[]]])('a subject with roles %j loses nothing', async (roles) => {
    const state = tenant(kind, [{ resource_id: A }]);
    const m = manifest(kind, roles as RoleBinding[] | undefined);
    expect(bindings(await api().plan(m))).toEqual([]);
    await api().apply(m);
    expect(state.log).toEqual([]);
  });

  it('a changed inherit on one of two scopes is one update and one no-change', async () => {
    const state = tenant(kind, [
      { resource_id: A, tenant_scope: [T1] },
      { resource_id: B },
    ]);
    const m = manifest(kind, [on('a', false), on('b')]);
    expect(bindings(await api().plan(m))).toEqual(['no-change', 'update']);
    await api().apply(m);
    expect(state.log).toEqual([`unassign ${A}`, `assign ${A}`]);
    expect(state.bodies[0]).toMatchObject({ inherit: false, tenant_scope: [T1] });
  });

  it('a rebind whose assign and restore both fail reports each error on its own', async () => {
    const state = tenant(kind, [{ resource_id: A }], { assign: 403 });
    const report = await api().apply(manifest(kind, [on('a', false)]));
    expect(state.log).toEqual([`unassign ${A}`, `assign ${A}`, `assign ${A}`]);
    expect(report.steps.map((s) => s.outcome).find((o) => o.status === 'rebind-failed')).toMatchObject({
      restoreSucceeded: false,
      message: expect.stringContaining('refused'),
      restoreMessage: expect.stringContaining('refused'),
    });
  });

  it('a new scope carries the tenant_scope all held ones share, whatever its order', async () => {
    const state = tenant(kind, [
      { resource_id: A, tenant_scope: [T1, T2] },
      { tenant_scope: [T2, T1] },
    ]);
    const m = manifest(kind, [on('a'), 'c', on('b')]);
    const create = (await api().plan(m)).actions.find((x) => x.change === 'create')!;
    expect(create.summary).toContain(T1);
    await api().apply(m);
    expect([...(state.bodies[0]!.tenant_scope as string[])].sort()).toEqual([T1, T2]);
  });

  it('prints the tenant_scope in code unit order, the same on every machine', async () => {
    tenant('users', [{ resource_id: A, tenant_scope: ['é', 'b', 'Z', 'a'] }]);
    const plan = await api().plan(manifest('users', [{ role: 'c', resource: 'a' }, { role: 'c', resource: 'b' }]));
    expect(plan.actions.filter((x) => x.change === 'create').map((x) => x.summary)).toEqual([
      expect.stringContaining('(tenant_scope Z, a, b, é)'),
    ]);
  });

  it('held scopes without a tenant_scope give the new one no tenant_scope key', async () => {
    const state = tenant(kind, [{ resource_id: A }]);
    await api().apply(manifest(kind, [on('a'), on('b')]));
    expect(Object.keys(state.bodies[0]!)).not.toContain('tenant_scope');
  });

  it('differing tenant_scope fails plan before any write, but only when something is to be created', async () => {
    const rows = [{ resource_id: A, tenant_scope: [T1] }, { tenant_scope: [T2] }];
    const state = tenant(kind, rows);
    const m = manifest(kind, [on('a'), 'c', on('b')]);
    await expect(api().plan(m)).rejects.toThrow(/"c".*tenant_scope/);
    await expect(api().apply(m)).rejects.toThrow(/tenant_scope/);
    expect(state.log).toEqual([]);
    expect(bindings(await api().plan(manifest(kind, [on('a')])))).toEqual(['no-change', 'remove']);
  });

  it('a resource the manifest creates matches no held assignment, the tenant-wide one included', async () => {
    tenant(kind, [{}]);
    const m = manifest(kind, [on('new')]);
    m.resources!.push({ key: 'new', name: 'new', resourceType: 'site' });
    expect(bindings(await api().plan(m))).toEqual(['create', 'remove']);
  });

  it.each([
    ['a resource twice', [on('a'), on('a')]],
    ['a resource twice with another inherit', [on('a'), on('a', false)]],
    ['tenant-wide twice', ['c', 'c']],
  ])('refuses %s with no wire call', async (_n, roles) => {
    const server = mockServer();
    let calls = 0;
    server.use(http.all(`${BASE_URL}/*`, () => ((calls += 1), HttpResponse.json([]))));
    await expect(api().plan(manifest(kind, roles))).rejects.toThrow(/"who".*"c".*(on "a"|tenant-wide).*more than once/);
    expect(calls).toBe(0);
  });
});

// S2-R6: AXIAM 1.8.0 answers 404 to an unassign that removed nothing.
describe.each(Object.keys(SUBJECTS) as Array<keyof typeof SUBJECTS>)('404 on unassign: %s', (kind) => {
  const api = () => managementClient().manifest;

  it('a Remove counts as done and the run goes on', async () => {
    const state = tenant(kind, [{ resource_id: A }, { resource_id: B }, {}], { unassign: 404 });
    const report = await api().apply(manifest(kind, [on('b')]));
    expect(state.log).toEqual(['unassign tenant', `unassign ${A}`]);
    expect(isComplete(report)).toBe(true);
    expect(report.steps.filter((s) => s.outcome.status === 'removed')).toHaveLength(2);
  });

  it('an Update goes on to the assign', async () => {
    const state = tenant(kind, [{ resource_id: A, inherit: true }], { unassign: 404 });
    const report = await api().apply(manifest(kind, [on('a', false)]));
    expect(state.log).toEqual([`unassign ${A}`, `assign ${A}`]);
    expect(isComplete(report)).toBe(true);
    expect(report.steps.at(-1)!.outcome.status).toBe('updated');
  });

  it('an Update whose assign fails after a 404 restores nothing', async () => {
    const state = tenant(kind, [{ resource_id: A, inherit: true }], { unassign: 404, assign: 403 });
    const report = await api().apply(manifest(kind, [on('a', false)]));
    expect(state.log).toEqual([`unassign ${A}`, `assign ${A}`]);
    expect(failure(report)).toBeDefined();
    expect(report.steps.at(-1)!.outcome.status).toBe('failed');
    expect(failure(report)!.message).toContain(
      'the previous assignment was already gone; the subject holds no such binding',
    );
  });

  it.each([
    ['a gateway page', '<html>default backend - 404</html>'],
    ['an empty body', null],
    ['another JSON body', '{"error":"no_route"}'],
    ['a JSON array', '["not_found"]'],
  ])('a 404 that is not the server own (%s) fails the step', async (_name, unassignBody) => {
    const removal = tenant(kind, [{ resource_id: A }, {}], { unassign: 404, unassignBody });
    const removed = await api().apply(manifest(kind, [on('a')]));
    expect(removal.log).toEqual(['unassign tenant']);
    expect(failure(removed)).toBeDefined();
    expect(isComplete(removed)).toBe(false);

    const update = tenant(kind, [{ resource_id: A, inherit: true }], { unassign: 404, unassignBody });
    const updated = await api().apply(manifest(kind, [on('a', false)]));
    expect(update.log).toEqual([`unassign ${A}`]);
    expect(failure(updated)).toBeDefined();
  });

  it('any other error on an unassign is still reported', async () => {
    tenant(kind, [{ resource_id: A }, {}], { unassign: 500 });
    const report = await api().apply(manifest(kind, [on('a')]));
    expect(failure(report)).toBeDefined();
  });

  it('a direct unassign call still fails with NotFoundError', async () => {
    tenant(kind, [{ resource_id: A }], { unassign: 404 });
    const { roles } = managementClient();
    const call = {
      users: () => roles.unassignFromUser(ROLE, SUBJECT, A),
      groups: () => roles.unassignFromGroup(ROLE, SUBJECT, A),
      'service-accounts': () => roles.unassignFromServiceAccount(ROLE, SUBJECT, A),
    }[kind];
    await expect(call()).rejects.toBeInstanceOf(NotFoundError);
  });
});
