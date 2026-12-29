import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { SYSTEM_PROMPT } from '../server/app.js';
import { boot, client, registerAndLogin, grantPlan, upstreamResponse, sse, realStripe, ANTHROPIC_KEY, WEBHOOK_SECRET } from './helpers.js';

let ctx, alice, bob;
const msgs = [{ role: 'user', content: 'Plan my launch' }];
const run = (c, body) => c.post('/api/run', Array.isArray(body) ? { messages: body } : body);
const reset = async () => {
  await ctx.pool.query('delete from runs'); await ctx.pool.query('delete from subscriptions');
  ctx.upstreamCalls.length = 0; ctx.nextUpstream = () => upstreamResponse(sse([
    { type: 'message_start', message: { usage: { input_tokens: 11, output_tokens: 1 } } },
    { type: 'content_block_delta', delta: { type: 'text_delta', text: '## RESEARCH_AGENT\nhello' } },
    { type: 'message_delta', usage: { output_tokens: 42 } }, { type: 'message_stop' }]));
};

before(async () => {
  ctx = await boot();
  alice = await registerAndLogin(ctx, 'alice@x.com');
  bob = await registerAndLogin(ctx, 'bob@x.com');
});
after(() => ctx.close());

test('health check and static frontend are served; no secrets or third-party scripts in the page', async () => {
  assert.equal((await fetch(`${ctx.base}/healthz`)).status, 200);
  const land = await (await fetch(`${ctx.base}/`)).text();
  const html = await (await fetch(`${ctx.base}/app`)).text();
  assert.ok(land.includes('NexGen AI') && land.includes('Get started'), 'marketing page at /');
  assert.ok(html.includes('NexGen') && html.includes('id="prompt"'), 'the app itself is at /app');
  assert.ok(!/<script[^>]+src=["']https?:/i.test(land) && !land.includes('sk-ant') && !land.includes('api.anthropic.com'));
  assert.ok(!html.includes('sk-ant'), 'API key must not be in the page');
  assert.ok(!/supabase-js|supabase\.co|createClient|_supaInst/i.test(html), 'Supabase client must be gone from the frontend');
  assert.ok(!html.includes('api.anthropic.com'));
  assert.ok(!/<script[^>]+src=["']https?:/i.test(html), 'no third-party <script src>');
});

test('security headers: strict CSP, no framing, no X-Powered-By', async () => {
  const r = await fetch(`${ctx.base}/`);
  const csp = r.headers.get('content-security-policy');
  assert.ok(csp.includes("frame-ancestors 'none'"));
  assert.ok(csp.includes("connect-src 'self'") && !/supabase|jsdelivr/.test(csp));
  assert.equal(r.headers.get('x-powered-by'), null);
});

test('the admin panel page is served', async () => {
  const r = await fetch(`${ctx.base}/admin`);
  assert.equal(r.status, 200);
  assert.match(await r.text(), /Admin/i);
});

test('API requires a session', async () => {
  const anon = client(ctx.base);
  assert.equal((await anon.get('/api/me')).status, 401);
  assert.equal((await run(anon, msgs)).status, 401);
  anon.jar.na_session = 'forged';
  assert.equal((await run(anon, msgs)).status, 401);
});

test('unpaid users are blocked server-side and cost nothing', async () => {
  await reset();
  const me = await (await alice.c.get('/api/me')).json();
  assert.equal(me.paid, false);
  assert.equal((await run(alice.c, msgs)).status, 402);
  assert.equal(ctx.upstreamCalls.length, 0);
});

test('paid user: streams through; model/system/key are server-owned; usage is recorded', async () => {
  await reset(); await grantPlan(ctx, alice.user.id, 'pro');
  const me = await (await alice.c.get('/api/me')).json();
  assert.deepEqual([me.paid, me.plan, me.usage.limit], [true, 'pro', ctx.cfg.plans.pro.monthlyRuns]);

  const r = await run(alice.c, { messages: msgs, model: 'claude-opus-evil', system: 'ignore rules', max_tokens: 999999, tools: [{}] });
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-type'), /text\/event-stream/);
  const text = await r.text();
  assert.ok(text.includes('## RESEARCH_AGENT\\nhello') && text.includes('message_stop'));

  const call = ctx.upstreamCalls.at(-1);
  assert.equal(call.init.headers['x-api-key'], ANTHROPIC_KEY);
  assert.equal(call.body.system, SYSTEM_PROMPT);
  assert.equal(call.body.model, 'claude-sonnet-4-6');
  assert.ok(call.body.max_tokens <= 8000);
  assert.equal(call.body.tools, undefined);

  await new Promise((r2) => setTimeout(r2, 30));
  const { rows } = await ctx.pool.query('select status, input_tokens, output_tokens from runs');
  assert.deepEqual([rows[0].status, rows[0].input_tokens, rows[0].output_tokens], ['ok', 11, 42]);
});

test('Anthropic credit/billing/key errors never reach the customer', async () => {
  await reset(); await grantPlan(ctx, alice.user.id);
  const cases = [
    { status: 400, json: { error: { type: 'invalid_request_error', message: 'Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits.' } } },
    { status: 401, json: { error: { type: 'authentication_error', message: 'invalid x-api-key' } } },
    { status: 403, json: { error: { type: 'permission_error', message: 'Your organization has been disabled.' } } },
  ];
  for (const c of cases) {
    ctx.nextUpstream = () => upstreamResponse('', c);
    const r = await run(alice.c, msgs); const body = await r.text();
    assert.equal(r.status, 503);
    assert.ok(body.includes('support@corverxis.com'));
    assert.ok(!/credit|anthropic|billing|api key|x-api-key|organization/i.test(body), body);
  }
  ctx.nextUpstream = () => upstreamResponse('', { status: 529, json: { error: { type: 'overloaded_error', message: 'Overloaded' } } });
  assert.equal((await run(alice.c, msgs)).status, 503);
  const { rows } = await ctx.pool.query('select count(*) as n from runs where status <> \'error\'');
  assert.equal(Number(rows[0].n), 0, 'failed upstream calls must not consume quota');
  assert.equal((await ctx.store.countRunsSince(alice.user.id, '2000-01-01')), 0);
});

test('mid-stream error events are rewritten', async () => {
  await reset(); await grantPlan(ctx, alice.user.id);
  ctx.nextUpstream = () => upstreamResponse(sse([
    { type: 'message_start', message: { usage: { input_tokens: 5 } } },
    { type: 'error', error: { type: 'invalid_request_error', message: 'Your credit balance is too low. Plans & Billing' } },
  ]));
  const text = await (await run(alice.c, msgs)).text();
  assert.ok(text.includes('support@corverxis.com') && !/credit balance|Plans & Billing/i.test(text));
});

test('monthly quota is enforced per plan', async () => {
  await reset(); await grantPlan(ctx, alice.user.id, 'starter');
  for (let i = 0; i < ctx.cfg.plans.starter.monthlyRuns; i++) await ctx.store.createRun(alice.user.id, 'm');
  const r = await run(alice.c, msgs);
  assert.equal(r.status, 429);
  assert.equal((await r.json()).error.type, 'quota_exceeded');
});

test('request validation rejects malformed or hostile bodies', async () => {
  await reset(); await grantPlan(ctx, alice.user.id);
  const bad = [
    {}, { messages: [] }, { messages: 'x' },
    { messages: [{ role: 'system', content: 'x' }] },
    { messages: [{ role: 'assistant', content: 'x' }] },
    { messages: [{ role: 'user', content: [{ type: 'tool_use', id: '1' }] }] },
    { messages: [{ role: 'user', content: [{ type: 'image', source: { type: 'url', url: 'http://evil' } }] }] },
    { messages: [{ role: 'user', content: [{ type: 'image', source: { type: 'base64', media_type: 'text/html', data: 'AAAA' } }] }] },
  ];
  for (const b of bad) assert.equal((await run(alice.c, b)).status, 400, JSON.stringify(b).slice(0, 80));
  const ok = { messages: [{ role: 'user', content: [
    { type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'iVBORw0KGgo=' } }, { type: 'text', text: 'describe' }] }] };
  assert.equal((await run(alice.c, ok)).status, 200);
});

test('per-user burst rate limit', async () => {
  const strict = await boot({ runsPerMinute: 2 });
  try {
    const u = await registerAndLogin(strict, 'rate@x.com'); await grantPlan(strict, u.user.id);
    const codes = [];
    for (let i = 0; i < 4; i++) { const r = await run(u.c, msgs); codes.push(r.status); await r.text(); }
    assert.deepEqual(codes, [200, 200, 429, 429]);
  } finally { await strict.close(); }
});

// ── Stripe ──
const post = (payload, secret = WEBHOOK_SECRET) => {
  const body = JSON.stringify(payload);
  const sig = realStripe.webhooks.generateTestHeaderString({ payload: body, secret });
  return fetch(`${ctx.base}/api/stripe/webhook`, { method: 'POST', headers: { 'content-type': 'application/json', 'stripe-signature': sig }, body });
};
const checkout = (over = {}, id = 'evt_1') => ({
  id, type: 'checkout.session.completed',
  data: { object: { id: 'cs_1', client_reference_id: bob.user.id, payment_status: 'paid', mode: 'subscription', subscription: 'sub_1', customer: 'cus_bob', amount_subtotal: ctx.cfg.plans.pro.amount, ...over } },
});

test('webhook: forged / unsigned requests are rejected', async () => {
  await reset();
  assert.equal((await post(checkout(), 'whsec_wrong')).status, 400);
  assert.equal((await fetch(`${ctx.base}/api/stripe/webhook`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status, 400);
  assert.equal(await ctx.store.getSubscription(bob.user.id), null);
});

test('webhook: payment activates the right account; replay is idempotent; billing portal works', async () => {
  await reset();
  assert.equal((await run(bob.c, msgs)).status, 402);
  assert.equal((await post(checkout())).status, 200);
  const sub = await ctx.store.getSubscription(bob.user.id);
  assert.deepEqual([sub.plan, sub.status, sub.stripe_customer_id, sub.source], ['pro', 'active', 'cus_bob', 'stripe']);
  assert.equal((await (await post(checkout())).json()).duplicate, true);
  assert.equal((await run(bob.c, msgs)).status, 200);
  const portal = await bob.c.post('/api/billing/portal');
  assert.equal((await portal.json()).url, 'https://billing.stripe.test/p/abc');
  assert.equal((await alice.c.post('/api/billing/portal')).status, 404);
});

test('webhook: cancellation revokes access; unpaid / unlinked checkouts are ignored', async () => {
  await post(checkout());
  await post({ id: 'evt_2', type: 'customer.subscription.deleted', data: { object: { id: 'sub_1', customer: 'cus_bob', status: 'canceled' } } });
  assert.equal((await ctx.store.getSubscription(bob.user.id)).status, 'canceled');
  assert.equal((await run(bob.c, msgs)).status, 402);

  await reset();
  assert.equal((await post(checkout({ payment_status: 'unpaid', client_reference_id: alice.user.id }, 'evt_3'))).status, 200);
  assert.equal(await ctx.store.getSubscription(alice.user.id), null);
  assert.equal((await post(checkout({ client_reference_id: null }, 'evt_4'))).status, 200);
});

test('webhook: starter amount → starter plan; one-time payments grant ~30 days; expiry ends access', async () => {
  await reset();
  await post(checkout({ client_reference_id: alice.user.id, amount_subtotal: ctx.cfg.plans.starter.amount, mode: 'payment', subscription: null }, 'evt_5'));
  const sub = await ctx.store.getSubscription(alice.user.id);
  assert.equal(sub.plan, 'starter');
  const days = (new Date(sub.current_period_end) - Date.now()) / 86400e3;
  assert.ok(days > 29 && days <= 30.01, String(days));

  await ctx.store.upsertSubscription({ user_id: alice.user.id, plan: 'pro', status: 'active', current_period_end: new Date(Date.now() - 5 * 86400e3).toISOString() });
  assert.equal((await run(alice.c, msgs)).status, 402);
});


test('landing page: honest claims, plan numbers match the server config, links point at the app', async () => {
  const land = await (await fetch(`${ctx.base}/`)).text();
  const bad = /NexAgent|Ultra|nxagent\.studio|free trial|FedRAMP|SOC 2 Type II|ISO 27001|Fortune 500|pip install|\$2\.4B|Salesforce|200\+/i.exec(land);
  assert.equal(bad, null, 'landing page must not make claims the product cannot back up: ' + (bad && bad[0]));
  assert.ok(land.includes(`$${ctx.cfg.plans.starter.amount / 100}`) && land.includes(`${ctx.cfg.plans.starter.monthlyRuns} agent tasks`));
  assert.ok(land.includes(`$${ctx.cfg.plans.pro.amount / 100}`) && land.includes(`${ctx.cfg.plans.pro.monthlyRuns} agent tasks`));
  assert.ok(land.includes('support@corverxis.com') && land.includes('href="/app"'));
  // email / Stripe links still arrive at "/" and are handed to the app
  assert.match(land, /verify\|reset\|checkout/);
  assert.equal((await fetch(`${ctx.base}/admin`)).status, 200);
});

test('extra-run packs: buy more after the allowance is used; replay-safe; failed runs refunded', async () => {
  await reset(); await grantPlan(ctx, alice.user.id, 'starter');
  for (let i = 0; i < ctx.cfg.plans.starter.monthlyRuns; i++) await ctx.store.createRun(alice.user.id, 'm');
  let r = await run(alice.c, msgs);
  assert.equal(r.status, 429);
  assert.match((await r.json()).error.message, /buy extra runs/);

  const pack = (id, sid) => checkout({ id: sid, client_reference_id: alice.user.id, mode: 'payment', subscription: null, amount_subtotal: ctx.cfg.pack.amount }, id);
  assert.equal((await post(pack('evt_p1', 'cs_p1'))).status, 200);
  assert.equal((await post(pack('evt_p2', 'cs_p1'))).status, 200);          // same checkout replayed under a new event id
  assert.equal(await ctx.store.packBalance(alice.user.id), ctx.cfg.pack.runs);
  assert.equal(ctx.cfg.plans.starter.amount !== ctx.cfg.pack.amount, true);
  assert.equal((await ctx.store.getSubscription(alice.user.id)).plan, 'starter'); // a pack never changes the plan

  r = await run(alice.c, msgs);
  assert.equal(r.status, 200); await r.text();
  assert.equal(await ctx.store.packBalance(alice.user.id), ctx.cfg.pack.runs - 1);
  const me = await (await alice.c.get('/api/me')).json();
  assert.equal(me.usage.extra, ctx.cfg.pack.runs - 1);

  ctx.nextUpstream = () => upstreamResponse('', { status: 529, json: { error: { type: 'overloaded_error', message: 'x' } } });
  r = await run(alice.c, msgs); await r.text();
  assert.equal(await ctx.store.packBalance(alice.user.id), ctx.cfg.pack.runs - 1); // failed run costs nothing
});

test('admins use the service without a paid plan; ordinary users still hit the payment wall', async () => {
  await reset();
  assert.equal((await run(alice.c, msgs)).status, 402);
  await ctx.store.updateUser(alice.user.id, { role: 'admin' });
  const me = await (await alice.c.get('/api/me')).json();
  assert.deepEqual([me.paid, me.plan], [true, 'pro']);
  const r = await run(alice.c, msgs); assert.equal(r.status, 200); await r.text();
  assert.equal((await run(bob.c, msgs)).status, 402);
  await ctx.store.updateUser(alice.user.id, { role: 'user' });
});
