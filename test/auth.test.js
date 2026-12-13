import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { boot, client, registerAndLogin, PASSWORD, totpNow, sec } from './helpers.js';

let ctx;
before(async () => { ctx = await boot(); });
after(() => ctx.close());

const lastMail = (type, to) => [...ctx.outbox].reverse().find((m) => m.type === type && m.to === to);

test('public config reports whether email is enabled', async () => {
  const j = await (await client(ctx.base).get('/api/auth/config')).json();
  assert.equal(j.emailEnabled, true);
});

test('signup validates input and enforces the password policy', async () => {
  const c = client(ctx.base);
  const bad = [
    { name: '', email: 'a@x.com', password: PASSWORD },
    { name: 'A', email: 'not-an-email', password: PASSWORD },
    { name: 'A', email: 'a@x.com', password: 'short' },
    { name: 'A', email: 'a@x.com', password: 'password123' },
    { name: 'A', email: 'alexander@x.com', password: 'alexander-rocks' },
  ];
  for (const b of bad) assert.equal((await c.post('/api/auth/signup', b)).status, 400, JSON.stringify(b));
});

test('signup → verify → login; session cookie is HttpOnly + SameSite=Lax and works', async () => {
  const c = client(ctx.base);
  let r = await c.post('/api/auth/signup', { name: 'Ann', email: 'Ann@X.com ', password: PASSWORD });
  assert.equal(r.status, 202);
  assert.equal((await r.json()).needsVerification, true);
  assert.equal(c.jar.na_session, undefined, 'must not be logged in before verifying');

  r = await c.post('/api/auth/login', { email: 'ann@x.com', password: PASSWORD });
  assert.equal(r.status, 403);
  assert.equal((await r.json()).error.type, 'email_not_verified');

  const mail = lastMail('verify', 'ann@x.com');
  assert.ok(mail, 'verification email sent to the normalised address');
  assert.equal((await c.post('/api/auth/verify-email', { token: 'garbage' })).status, 400);
  assert.equal((await c.post('/api/auth/verify-email', { token: mail.token })).status, 200);
  assert.equal((await c.post('/api/auth/verify-email', { token: mail.token })).status, 400, 'token is single-use');

  r = await c.post('/api/auth/login', { email: 'ann@x.com', password: PASSWORD });
  assert.equal(r.status, 200);
  const setCookie = r.headers.getSetCookie().find((x) => x.startsWith('na_session='));
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /SameSite=Lax/i);

  const me = await (await c.get('/api/me')).json();
  assert.equal(me.user.email, 'ann@x.com');
  assert.equal(me.user.role, 'user');
  assert.equal(me.paid, false);
});

test('no secrets ever leave the server in user payloads', async () => {
  const { c } = await registerAndLogin(ctx, 'leak@x.com');
  const text = await (await c.get('/api/me')).text();
  assert.ok(!/scrypt\$|password_hash|totp_secret/.test(text), text);
});

test('responses do not reveal which emails are registered', async () => {
  const c = client(ctx.base);
  await registerAndLogin(ctx, 'known@x.com');
  const a = await c.post('/api/auth/login', { email: 'known@x.com', password: 'wrong-password-1' });
  const b = await c.post('/api/auth/login', { email: 'nobody@x.com', password: 'wrong-password-1' });
  assert.equal(a.status, 401); assert.equal(b.status, 401);
  assert.deepEqual(await a.json(), await b.json());

  const dup = await c.post('/api/auth/signup', { name: 'X', email: 'known@x.com', password: PASSWORD });
  const fresh = await c.post('/api/auth/signup', { name: 'X', email: 'fresh@x.com', password: PASSWORD });
  assert.equal(dup.status, fresh.status);
  assert.deepEqual(await dup.json(), await fresh.json());

  const f1 = await c.post('/api/auth/forgot', { email: 'known@x.com' });
  const f2 = await c.post('/api/auth/forgot', { email: 'nobody@x.com' });
  assert.deepEqual(await f1.json(), await f2.json());
});

test('account locks after repeated failures, even for the right password', async () => {
  const { user } = await registerAndLogin(ctx, 'lock@x.com');
  const c = client(ctx.base);
  const statuses = [];
  for (let i = 0; i < 8; i++) statuses.push((await c.post('/api/auth/login', { email: 'lock@x.com', password: 'wrong-password-1' })).status);
  assert.deepEqual(statuses, [401, 401, 401, 401, 401, 401, 401, 429]);
  const r = await c.post('/api/auth/login', { email: 'lock@x.com', password: PASSWORD });
  assert.equal(r.status, 429);
  await ctx.store.updateUser(user.id, { locked_until: null }); // simulate the 15 minutes passing
  assert.equal((await c.post('/api/auth/login', { email: 'lock@x.com', password: PASSWORD })).status, 200);
});

test('logout destroys the server-side session', async () => {
  const { c } = await registerAndLogin(ctx, 'bye@x.com');
  const stolen = c.jar.na_session;
  assert.equal((await c.get('/api/me')).status, 200);
  await c.post('/api/auth/logout');
  assert.equal((await c.get('/api/me')).status, 401);
  const thief = client(ctx.base); thief.jar.na_session = stolen;
  assert.equal((await thief.get('/api/me')).status, 401, 'old cookie must be dead server-side');
});

test('password reset: single-use, policy enforced, signs out everywhere', async () => {
  const { c: laptop } = await registerAndLogin(ctx, 'reset@x.com');
  const c = client(ctx.base);
  await c.post('/api/auth/forgot', { email: 'reset@x.com' });
  const m1 = lastMail('reset', 'reset@x.com');
  assert.ok(m1);

  let r = await c.post('/api/auth/reset', { token: m1.token, password: 'short' });
  assert.equal(r.status, 400);
  const m2 = lastMail('reset', 'reset@x.com');
  assert.notEqual(m2.token, m1.token, 'a rejected password issues a fresh link');

  const newPw = 'a brand new passphrase';
  assert.equal((await c.post('/api/auth/reset', { token: m2.token, password: newPw })).status, 200);
  assert.equal((await c.post('/api/auth/reset', { token: m2.token, password: newPw })).status, 400);
  assert.equal((await laptop.get('/api/me')).status, 401, 'existing sessions are revoked');
  assert.equal((await c.post('/api/auth/login', { email: 'reset@x.com', password: PASSWORD })).status, 401);
  assert.equal((await c.post('/api/auth/login', { email: 'reset@x.com', password: newPw })).status, 200);
});

test('MFA: enrol, require at login, block replay, recovery codes, disable', async () => {
  const { c } = await registerAndLogin(ctx, 'mfa@x.com');
  const setup = await (await c.post('/api/auth/mfa/setup')).json();
  assert.match(setup.qr, /^data:image\/png;base64,/);
  assert.ok(setup.otpauthUrl.startsWith('otpauth://totp/'));

  assert.equal((await c.post('/api/auth/mfa/enable', { code: '000000' })).status, 400);
  const en = await (await c.post('/api/auth/mfa/enable', { code: totpNow(setup.secret) })).json();
  assert.equal(en.recoveryCodes.length, 8);
  assert.equal((await c.post('/api/auth/mfa/setup')).status, 409);

  // Stored secret is encrypted, never plaintext.
  const row = await ctx.store.getUserByEmail('mfa@x.com');
  assert.ok(!row.totp_secret.includes(setup.secret));

  // A fresh login now needs the second factor.
  const c2 = client(ctx.base);
  let r = await c2.post('/api/auth/login', { email: 'mfa@x.com', password: PASSWORD });
  const { mfaRequired, mfaToken } = await r.json();
  assert.equal(mfaRequired, true);
  assert.equal(c2.jar.na_session, undefined, 'no session until MFA passes');
  assert.equal((await c2.get('/api/me')).status, 401);

  assert.equal((await c2.post('/api/auth/login/mfa', { mfaToken, code: '123456' })).status, 401);
  assert.equal((await c2.post('/api/auth/login/mfa', { mfaToken: 'forged.token', code: totpNow(setup.secret) })).status, 401);
  // the code used while enabling is already spent → replay is rejected
  assert.equal((await c2.post('/api/auth/login/mfa', { mfaToken, code: totpNow(setup.secret) })).status, 401);
  const next = sec.totpAt(setup.secret, Math.floor(Date.now() / 30000) + 1);
  assert.equal((await c2.post('/api/auth/login/mfa', { mfaToken, code: next })).status, 200);
  assert.equal((await c2.get('/api/me')).status, 200);

  // Recovery code: works once.
  const c3 = client(ctx.base);
  const t3 = (await (await c3.post('/api/auth/login', { email: 'mfa@x.com', password: PASSWORD })).json()).mfaToken;
  assert.equal((await c3.post('/api/auth/login/mfa', { mfaToken: t3, code: en.recoveryCodes[0] })).status, 200);
  const c4 = client(ctx.base);
  const t4 = (await (await c4.post('/api/auth/login', { email: 'mfa@x.com', password: PASSWORD })).json()).mfaToken;
  assert.equal((await c4.post('/api/auth/login/mfa', { mfaToken: t4, code: en.recoveryCodes[0] })).status, 401, 'recovery codes are single-use');

  // Disable needs password + a valid factor.
  assert.equal((await c.post('/api/auth/mfa/disable', { password: 'nope-nope-nope', code: en.recoveryCodes[1] })).status, 400);
  assert.equal((await c.post('/api/auth/mfa/disable', { password: PASSWORD, code: en.recoveryCodes[1] })).status, 200);
  const c5 = client(ctx.base);
  assert.equal((await c5.post('/api/auth/login', { email: 'mfa@x.com', password: PASSWORD })).status, 200);
  assert.equal(c5.jar.na_session !== undefined, true);
});

test('change password requires the current one and revokes other sessions', async () => {
  const { c: a } = await registerAndLogin(ctx, 'chg@x.com');
  const b = client(ctx.base);
  await b.post('/api/auth/login', { email: 'chg@x.com', password: PASSWORD });
  assert.equal((await a.post('/api/auth/change-password', { currentPassword: 'wrong-password', newPassword: 'another long passphrase' })).status, 400);
  assert.equal((await a.post('/api/auth/change-password', { currentPassword: PASSWORD, newPassword: 'weak' })).status, 400);
  assert.equal((await a.post('/api/auth/change-password', { currentPassword: PASSWORD, newPassword: 'another long passphrase' })).status, 200);
  assert.equal((await a.get('/api/me')).status, 200, 'current session survives');
  assert.equal((await b.get('/api/me')).status, 401, 'other sessions are signed out');
});

test('CSRF: cross-site state-changing requests are rejected', async () => {
  const { c } = await registerAndLogin(ctx, 'csrf@x.com');
  const evil = await c.post('/api/auth/logout', {}, { origin: 'https://evil.example' });
  assert.equal(evil.status, 403);
  assert.equal((await c.get('/api/me')).status, 200, 'session untouched');
  const sf = await c.post('/api/auth/logout-all', {}, { 'sec-fetch-site': 'cross-site' });
  assert.equal(sf.status, 403);
  const own = await c.post('/api/auth/logout', {}, { origin: ctx.base });
  assert.equal(own.status, 200);
});

test('suspended accounts are locked out immediately', async () => {
  const { c, user } = await registerAndLogin(ctx, 'sus@x.com');
  await ctx.store.updateUser(user.id, { status: 'suspended' });
  const me = await c.get('/api/me');
  assert.equal(me.status, 403);
  assert.equal((await me.json()).error.type, 'suspended');
  assert.equal((await client(ctx.base).post('/api/auth/login', { email: 'sus@x.com', password: PASSWORD })).status, 403);
});

test('ADMIN_EMAILS grants admin only after the email is verified', async () => {
  const c = client(ctx.base);
  await c.post('/api/auth/signup', { name: 'Boss', email: 'boss@x.com', password: PASSWORD });
  assert.equal((await ctx.store.getUserByEmail('boss@x.com')).role, 'user', 'not admin merely by signing up');
  await c.post('/api/auth/verify-email', { token: lastMail('verify', 'boss@x.com').token });
  assert.equal((await ctx.store.getUserByEmail('boss@x.com')).role, 'admin');
});

test('per-IP rate limit on login attempts', async () => {
  const strict = await boot({ rateLimitScale: 1 });
  try {
    const c = client(strict.base);
    const codes = [];
    for (let i = 0; i < 32; i++) codes.push((await c.post('/api/auth/login', { email: 'x@x.com', password: 'whatever-pass' })).status);
    assert.equal(codes.slice(0, 30).every((s) => s === 401), true);
    assert.equal(codes[30], 429);
  } finally { await strict.close(); }
});

test('without email configured: instant login, nothing auto-promoted, reset disabled', async () => {
  const noMail = await boot({}, { email: false });
  try {
    const c = client(noMail.base);
    assert.equal((await (await c.get('/api/auth/config')).json()).emailEnabled, false);
    const r = await c.post('/api/auth/signup', { name: 'Boss', email: 'boss@x.com', password: PASSWORD });
    assert.equal(r.status, 201);
    assert.equal((await c.get('/api/me')).status, 200);
    assert.equal((await noMail.store.getUserByEmail('boss@x.com')).role, 'user', 'ADMIN_EMAILS must be ignored without verified email');
    assert.equal((await client(noMail.base).post('/api/auth/signup', { name: 'Boss', email: 'boss@x.com', password: PASSWORD })).status, 409);
    assert.equal((await c.post('/api/auth/forgot', { email: 'boss@x.com' })).status, 200);
    assert.equal(noMail.outbox.length, 0);
  } finally { await noMail.close(); }
});
