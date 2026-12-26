import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { boot, client, registerAndLogin } from './helpers.js';

let ctx, admin, alice;
before(async () => {
  ctx = await boot();
  admin = await registerAndLogin(ctx, 'boss@x.com');
  alice = await registerAndLogin(ctx, 'alice@x.com');
});
after(() => ctx.close());

const good = { name: 'Dana <b>Lee</b>', email: 'Dana@Corp.com', company: 'Corp', details: 'Triage inbound contracts and draft a risk summary.' };

test('public enquiry is stored (anonymous, no login needed) and email is normalised', async () => {
  const r = await client(ctx.base).post('/api/scoping', good);
  assert.equal(r.status, 200);
  const list = await (await admin.c.get('/api/admin/scoping')).json();
  assert.equal(list.requests.length, 1);
  assert.equal(list.requests[0].email, 'dana@corp.com');
  assert.equal(list.requests[0].status, 'new');
});

test('validation: missing name, bad email, short details are rejected; honeypot is silently dropped', async () => {
  const c = client(ctx.base);
  for (const bad of [{ ...good, name: '' }, { ...good, email: 'nope' }, { ...good, details: 'short' }]) {
    assert.equal((await c.post('/api/scoping', bad)).status, 400);
  }
  assert.equal((await c.post('/api/scoping', { ...good, website: 'http://spam' })).status, 200);
  const list = await (await admin.c.get('/api/admin/scoping')).json();
  assert.equal(list.requests.length, 1, 'bad + honeypot submissions were not stored');
});

test('admin-only: anon 401, normal user 403; admin can set status; bad status 400', async () => {
  assert.equal((await client(ctx.base).get('/api/admin/scoping')).status, 401);
  assert.equal((await alice.c.get('/api/admin/scoping')).status, 403);
  const id = (await (await admin.c.get('/api/admin/scoping')).json()).requests[0].id;
  assert.equal((await alice.c.post(`/api/admin/scoping/${id}`, { status: 'closed' })).status, 403);
  assert.equal((await admin.c.post(`/api/admin/scoping/${id}`, { status: 'bogus' })).status, 400);
  assert.equal((await admin.c.post(`/api/admin/scoping/${id}`, { status: 'contacted' })).status, 200);
  assert.equal((await (await admin.c.get('/api/admin/scoping')).json()).requests[0].status, 'contacted');
  assert.equal((await admin.c.post('/api/admin/scoping/999999', { status: 'closed' })).status, 404);
});

test('rate limit: at most 5 enquiries per hour per client', async () => {
  const c = client(ctx.base); let last;
  for (let i = 0; i < 6; i++) last = await c.post('/api/scoping', good);
  assert.equal(last.status, 429);
});
