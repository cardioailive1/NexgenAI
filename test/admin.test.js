import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { boot, client, registerAndLogin, PASSWORD, okStream } from './helpers.js';

let ctx, admin, alice, bob;
before(async () => {
  ctx = await boot();
  admin = await registerAndLogin(ctx, 'boss@x.com'); // listed in ADMIN_EMAILS → promoted on verification
  // role is read live from the DB, so the existing session already sees it
  alice = await registerAndLogin(ctx, 'alice@x.com', { name: 'Alice' });
  bob = await registerAndLogin(ctx, 'bob@x.com', { name: 'Bob <script>' });
});
after(() => ctx.close());

const json = async (r) => r.json();

test('the bootstrap admin really is an admin', async () => {
  assert.equal((await json(await admin.c.get('/api/me'))).user.role, 'admin');
});

test('access control: anonymous → 401, regular user → 403, on every admin route', async () => {
  const anon = client(ctx.base);
  const targets = [['GET', '/api/admin/users'], ['GET', '/api/admin/stats'], ['GET', '/api/admin/audit'],
    ['PATCH', `/api/admin/users/${bob.user.id}`], ['POST', `/api/admin/users/${bob.user.id}/subscription`],
    ['POST', `/api/admin/users/${bob.user.id}/reset-mfa`], ['POST', `/api/admin/users/${bob.user.id}/revoke-sessions`]];
  for (const [m, p] of targets) {
    assert.equal((await anon.req(m, p, m === 'GET' ? undefined : {})).status, 401, `anon ${m} ${p}`);
    assert.equal((await alice.c.req(m, p, m === 'GET' ? undefined : { role: 'admin' })).status, 403, `user ${m} ${p}`);
  }
  // privilege escalation attempt: a user can't make themselves admin
  assert.equal((await alice.c.patch(`/api/admin/users/${alice.user.id}`, { role: 'admin' })).status, 403);
  assert.equal((await ctx.store.getUserByEmail('alice@x.com')).role, 'user');
});

test('list + search users; payload never contains secrets', async () => {
  const all = await admin.c.get('/api/admin/users');
  const text = await all.text();
  assert.ok(!/scrypt\$|password_hash|totp_secret/.test(text));
  const j = JSON.parse(text);
  assert.ok(j.total >= 3);
  const found = await json(await admin.c.get('/api/admin/users?search=alice'));
  assert.deepEqual(found.users.map((u) => u.email), ['alice@x.com']);
  assert.equal(found.users[0].subscription, null);
  assert.equal(found.users[0].runsThisMonth, 0);
});

test('suspend kills sessions immediately; reinstate restores sign-in', async () => {
  const { c, user } = await registerAndLogin(ctx, 'carol@x.com');
  assert.equal((await c.get('/api/me')).status, 200);
  const r = await admin.c.patch(`/api/admin/users/${user.id}`, { status: 'suspended' });
  assert.equal(r.status, 200);
  assert.equal((await c.get('/api/me')).status, 401, 'session deleted');
  assert.equal((await client(ctx.base).post('/api/auth/login', { email: 'carol@x.com', password: PASSWORD })).status, 403);
  assert.equal((await admin.c.patch(`/api/admin/users/${user.id}`, { status: 'active' })).status, 200);
  assert.equal((await client(ctx.base).post('/api/auth/login', { email: 'carol@x.com', password: PASSWORD })).status, 200);
});

test('lockout protections: no self-demotion, env admins stay admins, bad input rejected', async () => {
  const self = await admin.c.patch(`/api/admin/users/${admin.user.id}`, { status: 'suspended' });
  assert.equal(self.status, 409);
  assert.equal((await admin.c.patch(`/api/admin/users/${admin.user.id}`, { role: 'user' })).status, 409);

  assert.equal((await admin.c.patch(`/api/admin/users/${bob.user.id}`, { role: 'superuser' })).status, 400);
  assert.equal((await admin.c.patch(`/api/admin/users/${bob.user.id}`, {})).status, 400);
  assert.equal((await admin.c.patch(`/api/admin/users/not-a-uuid`, { role: 'user' })).status, 404);
  assert.equal((await admin.c.patch(`/api/admin/users/00000000-0000-4000-8000-000000000000`, { role: 'user' })).status, 404);

  // A second admin who is listed in ADMIN_EMAILS can't be demoted through the panel.
  ctx.cfg.adminEmails.add('dave@x.com');
  const dave = await registerAndLogin(ctx, 'dave@x.com');
  assert.equal((await json(await dave.c.get('/api/me'))).user.role, 'admin');
  const r = await admin.c.patch(`/api/admin/users/${dave.user.id}`, { role: 'user' });
  assert.equal(r.status, 409);
  assert.equal((await json(r)).error.type, 'env_admin');
});

test('promote a user to admin → they gain access; demote → access gone', async () => {
  const { c, user } = await registerAndLogin(ctx, 'erin@x.com');
  assert.equal((await c.get('/api/admin/users')).status, 403);
  assert.equal((await admin.c.patch(`/api/admin/users/${user.id}`, { role: 'admin' })).status, 200);
  assert.equal((await c.get('/api/admin/users')).status, 200, 'role is checked live, no re-login needed');
  assert.equal((await admin.c.patch(`/api/admin/users/${user.id}`, { role: 'user' })).status, 200);
  assert.equal((await c.get('/api/admin/users')).status, 403);
});

test('grant / revoke a plan; the user gains and loses the ability to run', async () => {
  const run = (c) => c.post('/api/run', { messages: [{ role: 'user', content: 'hi' }] });
  assert.equal((await run(alice.c)).status, 402);

  assert.equal((await admin.c.post(`/api/admin/users/${alice.user.id}/subscription`, { plan: 'bogus' })).status, 400);
  assert.equal((await admin.c.post(`/api/admin/users/${alice.user.id}/subscription`, { plan: 'pro', days: 99999 })).status, 400);
  const g = await admin.c.post(`/api/admin/users/${alice.user.id}/subscription`, { plan: 'pro', days: 30 });
  assert.equal(g.status, 200);
  const gj = await json(g);
  assert.equal(gj.subscription.plan, 'pro');
  assert.equal(gj.subscription.source, 'admin');
  assert.equal(gj.subscription.active, true);

  const r = await run(alice.c);
  assert.equal(r.status, 200);
  assert.ok((await r.text()).includes('RESEARCH_AGENT'));

  await admin.c.post(`/api/admin/users/${alice.user.id}/subscription`, { plan: 'pro', status: 'canceled' });
  assert.equal((await run(alice.c)).status, 402);
});

test('reset MFA, revoke sessions, send reset email', async () => {
  const { c, user } = await registerAndLogin(ctx, 'frank@x.com');
  const setup = await json(await c.post('/api/auth/mfa/setup'));
  const { totpAt } = await import('../server/security.js');
  await c.post('/api/auth/mfa/enable', { code: totpAt(setup.secret, Math.floor(Date.now() / 30000)) });
  assert.equal((await ctx.store.getUserById(user.id)).totp_enabled, true);

  assert.equal((await admin.c.post(`/api/admin/users/${user.id}/reset-mfa`)).status, 200);
  const row = await ctx.store.getUserById(user.id);
  assert.equal(row.totp_enabled, false);
  assert.equal(row.totp_secret, null);

  assert.equal((await admin.c.post(`/api/admin/users/${user.id}/send-reset`)).status, 200);
  assert.equal(ctx.outbox.at(-1).type, 'reset');
  assert.equal(ctx.outbox.at(-1).to, 'frank@x.com');

  assert.equal((await c.get('/api/me')).status, 200);
  assert.equal((await admin.c.post(`/api/admin/users/${user.id}/revoke-sessions`)).status, 200);
  assert.equal((await c.get('/api/me')).status, 401);
});

test('every admin action is in the audit log, attributed to the admin', async () => {
  const a = await json(await admin.c.get('/api/admin/audit?limit=100'));
  const actions = a.entries.map((e) => e.action);
  for (const want of ['user.update', 'subscription.set', 'user.reset_mfa', 'user.revoke_sessions', 'user.send_reset']) {
    assert.ok(actions.includes(want), `missing ${want}`);
  }
  assert.ok(a.entries.every((e) => e.actor_email === 'boss@x.com'));
  assert.ok(a.entries.find((e) => e.action === 'subscription.set').target_email);
  assert.equal((await alice.c.get('/api/admin/audit')).status, 403);
});

test('stats reflect users, plans and usage', async () => {
  await admin.c.post(`/api/admin/users/${bob.user.id}/subscription`, { plan: 'starter' });
  await bob.c.post('/api/run', { messages: [{ role: 'user', content: 'hi' }] }).then((r) => r.text());
  await new Promise((r) => setTimeout(r, 30));
  const s = await json(await admin.c.get('/api/admin/stats'));
  assert.ok(s.users >= 6 && s.admins >= 2);
  assert.equal(s.activePlans.starter, 1);
  assert.ok(s.runsThisMonth >= 1);
  const row = (await json(await admin.c.get('/api/admin/users?search=bob'))).users[0];
  assert.equal(row.runsThisMonth, 1);
  assert.equal(row.subscription.plan, 'starter');
});
