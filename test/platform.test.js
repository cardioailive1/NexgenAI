import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { boot, client, registerAndLogin, grantPlan, upstreamResponse, sse } from './helpers.js';

let ctx, alice, bob, admin;
const okUp = () => upstreamResponse(sse([
  { type: 'message_start', message: { usage: { input_tokens: 9, output_tokens: 1 } } },
  { type: 'content_block_delta', delta: { type: 'text_delta', text: '## RESEARCH_AGENT\nfacts\n## ANALYSIS_AGENT\nx\n## ACTION_AGENT\ny\n## QUALITY_AGENT\nz' } },
  { type: 'message_delta', usage: { output_tokens: 33 } }, { type: 'message_stop' }]));

before(async () => {
  ctx = await boot();
  admin = await registerAndLogin(ctx, 'boss@x.com');
  alice = await registerAndLogin(ctx, 'alice@x.com');
  bob = await registerAndLogin(ctx, 'bob@x.com');
  await grantPlan(ctx, alice.user.id, 'pro');
  ctx.nextUpstream = okUp;
});
after(() => ctx.close());

const bearer = (key, body) => fetch(`${ctx.base}/api/v1/run`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` }, body: JSON.stringify(body) });

test('readiness endpoint checks the database and reports the environment', async () => {
  const j = await (await fetch(`${ctx.base}/readyz`)).json();
  assert.equal(j.ok, true); assert.equal(j.db, 'up'); assert.ok(['development', 'production', 'staging'].includes(j.env));
  const r = await fetch(`${ctx.base}/healthz`);
  assert.ok(r.headers.get('x-request-id'), 'every response carries a request id');
});

test('API keys: create (shown once, stored hashed), list, run via bearer, revoke', async () => {
  const made = await (await alice.c.post('/api/keys', { name: 'CRM sync' })).json();
  assert.match(made.key, /^nxk_/);
  const row = await ctx.pool.query('select key_hash, prefix from api_keys');
  assert.ok(!JSON.stringify(row.rows).includes(made.key), 'plaintext key is never stored');
  const list = await (await alice.c.get('/api/keys')).json();
  assert.equal(list.keys.length, 1); assert.ok(!JSON.stringify(list).includes(made.key));
  assert.equal((await (await bob.c.get('/api/keys')).json()).keys.length, 0, 'keys are private to their owner');

  const r = await bearer(made.key, { prompt: 'Summarise our Q3 churn' });
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.match(j.output, /QUALITY_AGENT/); assert.equal(j.usage.output_tokens, 33); assert.ok(j.remaining_runs >= 0);
  const run = (await ctx.pool.query("select source, status, duration_ms from runs order by id desc limit 1")).rows[0];
  assert.deepEqual([run.source, run.status], ['api', 'ok']); assert.ok(run.duration_ms >= 0);
  assert.equal((await alice.c.get('/api/history')).status, 200);

  assert.equal((await alice.c.req('DELETE', `/api/keys/${made.id}`)).status, 200);
  assert.equal((await bearer(made.key, { prompt: 'again please' })).status, 401, 'revoked key stops working at once');
});

test('API keys: bad/missing keys 401; no plan → 402; bob cannot revoke alice’s key; max 5 keys', async () => {
  assert.equal((await bearer('nxk_' + 'a'.repeat(30), { prompt: 'hello there' })).status, 401);
  assert.equal((await fetch(`${ctx.base}/api/v1/run`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status, 401);
  const k = await (await bob.c.post('/api/keys', { name: 'bob' })).json();
  assert.equal((await bearer(k.key, { prompt: 'hello there' })).status, 402, 'same payment/entitlement rules as the web app');
  const ak = await (await alice.c.post('/api/keys', { name: 'a1' })).json();
  assert.equal((await bob.c.req('DELETE', `/api/keys/${ak.id}`)).status, 404);
  for (let i = 0; i < 4; i++) assert.equal((await alice.c.post('/api/keys', { name: 'k' + i })).status, 201);
  assert.equal((await alice.c.post('/api/keys', { name: 'one too many' })).status, 409);
  assert.equal((await client(ctx.base).post('/api/keys', { name: 'x' })).status, 401);
});

test('API run: upstream failure returns only the support message, never provider detail', async () => {
  const k = await (await alice.c.post('/api/keys', { name: 'x' }).catch(() => null))?.json?.();
  const key = k && k.key ? k.key : (await (async () => { await ctx.pool.query('delete from api_keys'); return (await (await alice.c.post('/api/keys', { name: 'fresh' })).json()).key; })());
  ctx.nextUpstream = () => upstreamResponse('', { status: 402, json: { error: { type: 'billing_error', message: 'credit balance is too low — anthropic billing' } } });
  const r = await bearer(key, { prompt: 'hello there' });
  const text = await r.text();
  assert.equal(r.status, 503); assert.ok(text.includes('support@corverxis.com')); assert.ok(!/credit|anthropic|billing/i.test(text));
  ctx.nextUpstream = okUp;
});

test('admin monitoring: aggregates runs, errors, latency, tokens and API usage; admin only', async () => {
  assert.equal((await alice.c.get('/api/admin/metrics')).status, 403);
  assert.equal((await client(ctx.base).get('/api/admin/metrics')).status, 401);
  const m = await (await admin.c.get('/api/admin/metrics')).json();
  assert.ok(m.runs >= 2 && m.ok >= 1 && m.error >= 1 && m.api >= 1, JSON.stringify(m));
  assert.ok(m.errorRate > 0 && m.errorRate < 1); assert.equal(m.perDay.length, 14);
  assert.ok(m.output_tokens >= 33); assert.ok(Array.isArray(m.recentFailures) && m.recentFailures.length >= 1);
  assert.ok(!JSON.stringify(m).includes('@'), 'no user emails or content in the metrics payload');
});

import { scoreCase, runEvals } from '../server/evals.js';
import { readFileSync } from 'node:fs';

test('eval scoring: passes good output, flags missing sections, leakage, short and slow answers', () => {
  const c = { id: 'x', mustContain: ['QUALITY_AGENT'], mustMatch: ['renew'], mustNotMatch: ['billing'], minChars: 20, maxSeconds: 5 };
  assert.equal(scoreCase(c, { output: '## QUALITY_AGENT auto-renew is risky', seconds: 1 }).pass, true);
  const bad = scoreCase(c, { output: 'billing', seconds: 9 });
  assert.equal(bad.pass, false); assert.equal(bad.fails.length, 5);
  assert.equal(scoreCase(c, { error: 'HTTP 503' }).pass, false);
});

test('eval runner end to end against the real server using an API key; shipped cases are valid', async () => {
  const cases = JSON.parse(readFileSync(new URL('../evals/cases.json', import.meta.url), 'utf8'));
  assert.ok(cases.length >= 3 && cases.every((c) => c.id && c.prompt));
  const key = (await (await alice.c.post('/api/keys', { name: 'eval' }).then((r) => r.status === 201 ? r : (ctx.pool.query('delete from api_keys').then(() => alice.c.post('/api/keys', { name: 'eval' }))))).json()).key;
  const long = '## RESEARCH_AGENT\n' + 'finding about renew and churn. '.repeat(20) + '\n## ANALYSIS_AGENT\na\n## ACTION_AGENT\nb\n## QUALITY_AGENT\nc';
  ctx.nextUpstream = () => upstreamResponse(sse([{ type: 'content_block_delta', delta: { type: 'text_delta', text: long } }, { type: 'message_stop' }]));
  const res = await runEvals({ base: ctx.base, key, cases });
  assert.deepEqual(res.map((r) => r.pass), cases.map(() => true), JSON.stringify(res));
  ctx.nextUpstream = okUp;
});

test('plan defaults and payment links come from config, not hard-coded in the page', async () => {
  const ctx = await boot({ email: false });
  const r = await fetch(ctx.base + '/api/auth/config').then((x) => x.json());
  assert.ok(r.paymentLinks && 'starter' in r.paymentLinks && 'pro' in r.paymentLinks);
  assert.equal(ctx.cfg.plans.starter.amount, 19900);
  assert.equal(ctx.cfg.plans.starter.monthlyRuns, 100);
  assert.equal(ctx.cfg.plans.pro.amount, 44900);
  assert.equal(ctx.cfg.plans.pro.monthlyRuns, 500);
  const fs = await import('node:fs');
  assert.ok(!/buy\.stripe\.com/.test(fs.readFileSync('public/app.html', 'utf8')));
  await ctx.close();
});
