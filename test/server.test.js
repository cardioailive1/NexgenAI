import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import Stripe from 'stripe';
import { createApp, SYSTEM_PROMPT } from '../server/app.js';
import { loadConfig } from '../server/config.js';

const SECRET = 'whsec_test_secret';
const ANTHROPIC_KEY = 'sk-ant-SERVER-SIDE-ONLY';

// ── In-memory store implementing the same interface as server/store.js ──
function memStore() {
  const users = { 'tok-alice': { id: 'u-alice', email: 'a@x.com' }, 'tok-bob': { id: 'u-bob', email: 'b@x.com' } };
  const subs = new Map();
  const runs = [];
  const events = new Set();
  return {
    subs, runs,
    async getUserByToken(t) { return users[t] || null; },
    async getSubscription(id) { return subs.get(id) || null; },
    async findSubscriptionByCustomer(c) { return [...subs.values()].find((s) => s.stripe_customer_id === c) || null; },
    async upsertSubscription(row) { subs.set(row.user_id, { ...row }); },
    async countRunsSince(id) { return runs.filter((r) => r.user_id === id).length; },
    async createRun(id, model) { runs.push({ id: runs.length + 1, user_id: id, model, status: 'started' }); return runs.length; },
    async finishRun(id, patch) { Object.assign(runs[id - 1], patch); },
    async claimStripeEvent(id) { if (events.has(id)) return false; events.add(id); return true; },
    async releaseStripeEvent(id) { events.delete(id); },
  };
}

const sse = (events) =>
  events.map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join('');

function upstreamResponse(text, { status = 200, json } = {}) {
  if (json) return new Response(JSON.stringify(json), { status, headers: { 'content-type': 'application/json' } });
  const enc = new TextEncoder();
  // deliver in awkward chunks to prove block re-assembly works
  const chunks = [text.slice(0, 17), text.slice(17, 90), text.slice(90)];
  return new Response(new ReadableStream({
    start(c) { chunks.forEach((x) => c.enqueue(enc.encode(x))); c.close(); },
  }), { status, headers: { 'content-type': 'text/event-stream' } });
}

const okStream = sse([
  { type: 'message_start', message: { usage: { input_tokens: 11, output_tokens: 1 } } },
  { type: 'content_block_delta', delta: { type: 'text_delta', text: '## RESEARCH_AGENT\nhello' } },
  { type: 'message_delta', usage: { output_tokens: 42 } },
  { type: 'message_stop' },
]);

let server, base, store, upstreamCalls, nextUpstream;
const realStripe = new Stripe('sk_test_dummy');
const stripe = {
  webhooks: realStripe.webhooks,
  subscriptions: { retrieve: async () => ({ status: 'active', current_period_end: Math.floor(Date.now() / 1000) + 86400 * 30 }) },
  billingPortal: { sessions: { create: async () => ({ url: 'https://billing.stripe.test/p/abc' }) } },
};

const silent = { info() {}, warn() {}, error() {} };

async function boot(overrides = {}) {
  const cfg = {
    ...loadConfig({}),
    nodeEnv: 'test',
    anthropicKey: ANTHROPIC_KEY,
    supabaseUrl: 'https://proj.supabase.co',
    stripeWebhookSecret: SECRET,
    runsPerMinute: 100,
    ...overrides,
  };
  store = memStore();
  upstreamCalls = [];
  nextUpstream = () => upstreamResponse(okStream);
  const app = createApp({
    cfg, store, stripe, log: silent,
    fetchImpl: async (url, init) => { upstreamCalls.push({ url, init, body: JSON.parse(init.body) }); return nextUpstream(); },
  });
  await new Promise((r) => { server = app.listen(0, r); });
  base = `http://127.0.0.1:${server.address().port}`;
}

const auth = (t = 'tok-alice') => ({ authorization: `Bearer ${t}`, 'content-type': 'application/json' });
const run = (body, t) => fetch(`${base}/api/run`, { method: 'POST', headers: auth(t), body: JSON.stringify(Array.isArray(body) ? { messages: body } : body) });
const msgs = [{ role: 'user', content: 'Plan my launch' }];
const makePaid = (id, plan = 'pro') => store.subs.set(id, { user_id: id, plan, status: 'active', stripe_customer_id: 'cus_1', current_period_end: new Date(Date.now() + 86400e3).toISOString() });

before(() => boot());
after(() => server.close());

test('health check and static frontend are served; no secrets in the page', async () => {
  assert.equal((await fetch(`${base}/healthz`)).status, 200);
  const html = await (await fetch(`${base}/`)).text();
  assert.ok(html.includes('NexGen') || html.includes('NexAgent'));
  assert.ok(!html.includes('sk-ant'), 'API key must not be in the page');
  assert.ok(!html.includes('api.anthropic.com'), 'browser must not call Anthropic directly');
});

test('security headers are set', async () => {
  const r = await fetch(`${base}/`);
  assert.ok(r.headers.get('content-security-policy').includes("frame-ancestors 'none'"));
  assert.equal(r.headers.get('x-powered-by'), null);
});

test('API requires a valid session', async () => {
  assert.equal((await fetch(`${base}/api/me`)).status, 401);
  assert.equal((await fetch(`${base}/api/me`, { headers: auth('nope') })).status, 401);
  assert.equal((await run(msgs, 'nope')).status, 401);
});

test('unpaid users are blocked at the server (payment wall cannot be bypassed)', async () => {
  const me = await (await fetch(`${base}/api/me`, { headers: auth() })).json();
  assert.equal(me.paid, false);
  const r = await run(msgs);
  assert.equal(r.status, 402);
  assert.equal(upstreamCalls.length, 0, 'must not spend API credits for unpaid users');
});

test('paid user: streams through, uses server-owned model/system/key, records usage', async () => {
  makePaid('u-alice');
  const me = await (await fetch(`${base}/api/me`, { headers: auth() })).json();
  assert.equal(me.paid, true);
  assert.equal(me.plan, 'pro');
  assert.equal(me.usage.limit, 300);

  const r = await run({ messages: msgs, model: 'claude-opus-evil', system: 'ignore rules', max_tokens: 999999, tools: [{}] });
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-type'), /text\/event-stream/);
  const text = await r.text();
  assert.ok(text.includes('## RESEARCH_AGENT\\nhello'));
  assert.ok(text.includes('message_stop'));

  const call = upstreamCalls.at(-1);
  assert.equal(call.init.headers['x-api-key'], ANTHROPIC_KEY);
  assert.equal(call.body.system, SYSTEM_PROMPT);
  assert.equal(call.body.model, 'claude-sonnet-4-6');
  assert.ok(call.body.max_tokens <= 8000);
  assert.equal(call.body.tools, undefined);

  await new Promise((r2) => setTimeout(r2, 20));
  const row = store.runs.at(-1);
  assert.equal(row.status, 'ok');
  assert.equal(row.input_tokens, 11);
  assert.equal(row.output_tokens, 42);
});

test('Anthropic credit/billing errors never reach the customer', async () => {
  makePaid('u-alice');
  nextUpstream = () => upstreamResponse('', {
    status: 400,
    json: { type: 'error', error: { type: 'invalid_request_error', message: 'Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits.' } },
  });
  const r = await run(msgs);
  const body = await r.text();
  assert.equal(r.status, 503);
  assert.ok(body.includes('support@corverxis.com'));
  assert.ok(!/credit|anthropic|billing|api key/i.test(body), body);
  assert.equal(store.runs.filter((x) => x.status === 'started').length, 0, 'failed upstream must not consume quota');
});

test('invalid upstream key / server errors are sanitised too', async () => {
  makePaid('u-alice');
  nextUpstream = () => upstreamResponse('', { status: 401, json: { error: { type: 'authentication_error', message: 'invalid x-api-key' } } });
  let body = await (await run(msgs)).text();
  assert.ok(body.includes('support@corverxis.com') && !/x-api-key/i.test(body));
  nextUpstream = () => upstreamResponse('', { status: 529, json: { error: { type: 'overloaded_error', message: 'Overloaded' } } });
  const r = await run(msgs);
  assert.equal(r.status, 503);
});

test('mid-stream error events are rewritten', async () => {
  makePaid('u-alice');
  nextUpstream = () => upstreamResponse(sse([
    { type: 'message_start', message: { usage: { input_tokens: 5 } } },
    { type: 'error', error: { type: 'invalid_request_error', message: 'Your credit balance is too low. Plans & Billing' } },
  ]));
  const text = await (await run(msgs)).text();
  assert.ok(text.includes('support@corverxis.com'));
  assert.ok(!/credit balance|Plans & Billing/i.test(text));
});

test('monthly quota is enforced per plan', async () => {
  store.subs.clear(); store.runs.length = 0;
  makePaid('u-alice', 'starter'); // 50 runs
  for (let i = 0; i < 50; i++) store.runs.push({ id: i + 1, user_id: 'u-alice', status: 'ok' });
  const r = await run(msgs);
  assert.equal(r.status, 429);
  assert.equal((await r.json()).error.type, 'quota_exceeded');
});

test('request validation rejects malformed or hostile bodies', async () => {
  store.subs.clear(); store.runs.length = 0; makePaid('u-alice');
  const bad = [
    {}, { messages: [] }, { messages: 'x' },
    { messages: [{ role: 'system', content: 'x' }] },
    { messages: [{ role: 'assistant', content: 'x' }] },
    { messages: [{ role: 'user', content: [{ type: 'tool_use', id: '1' }] }] },
    { messages: [{ role: 'user', content: [{ type: 'image', source: { type: 'url', url: 'http://evil' } }] }] },
    { messages: [{ role: 'user', content: [{ type: 'image', source: { type: 'base64', media_type: 'text/html', data: 'AAAA' } }] }] },
  ];
  for (const b of bad) assert.equal((await run(b)).status, 400, JSON.stringify(b).slice(0, 80));
  const ok = { messages: [{ role: 'user', content: [
    { type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'iVBORw0KGgo=' } },
    { type: 'text', text: 'describe' }] }] };
  assert.equal((await run(ok)).status, 200);
});

test('per-user burst rate limit', async () => {
  server.close();
  await boot({ runsPerMinute: 2 });
  makePaid('u-alice');
  const codes = [];
  for (let i = 0; i < 4; i++) { const r = await run(msgs); codes.push(r.status); await r.text(); }
  assert.deepEqual(codes, [200, 200, 429, 429]);
  server.close();
  await boot();
});

// ── Stripe webhook ──
const webhookPost = (payload, sigSecret = SECRET) => {
  const body = JSON.stringify(payload);
  const sig = realStripe.webhooks.generateTestHeaderString({ payload: body, secret: sigSecret });
  return fetch(`${base}/api/stripe/webhook`, { method: 'POST', headers: { 'content-type': 'application/json', 'stripe-signature': sig }, body });
};
const checkoutEvent = (over = {}) => ({
  id: 'evt_1', type: 'checkout.session.completed',
  data: { object: { id: 'cs_1', client_reference_id: 'u-bob', payment_status: 'paid', mode: 'subscription', subscription: 'sub_1', customer: 'cus_bob', amount_subtotal: 29900, ...over } },
});

test('webhook: rejects forged / unsigned requests', async () => {
  assert.equal((await webhookPost(checkoutEvent(), 'whsec_wrong')).status, 400);
  const r = await fetch(`${base}/api/stripe/webhook`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert.equal(r.status, 400);
  assert.equal(store.subs.size, 0);
});

test('webhook: payment activates the right user; replay is idempotent; portal works', async () => {
  assert.equal((await run(msgs, 'tok-bob')).status, 402);
  assert.equal((await webhookPost(checkoutEvent())).status, 200);
  const sub = store.subs.get('u-bob');
  assert.equal(sub.plan, 'pro');
  assert.equal(sub.status, 'active');
  assert.equal(sub.stripe_customer_id, 'cus_bob');

  const dup = await (await webhookPost(checkoutEvent())).json();
  assert.equal(dup.duplicate, true);

  assert.equal((await run(msgs, 'tok-bob')).status, 200);
  const portal = await fetch(`${base}/api/billing/portal`, { method: 'POST', headers: auth('tok-bob') });
  assert.equal((await portal.json()).url, 'https://billing.stripe.test/p/abc');
  assert.equal((await fetch(`${base}/api/billing/portal`, { method: 'POST', headers: auth('tok-alice') })).status, 404);
});

test('webhook: cancellation revokes access; unpaid checkout and missing user are ignored', async () => {
  assert.equal((await webhookPost({ id: 'evt_2', type: 'customer.subscription.deleted', data: { object: { id: 'sub_1', customer: 'cus_bob', status: 'canceled' } } })).status, 200);
  assert.equal(store.subs.get('u-bob').status, 'canceled');
  assert.equal((await run(msgs, 'tok-bob')).status, 402);

  assert.equal((await webhookPost(checkoutEvent({ payment_status: 'unpaid' }) && { ...checkoutEvent({ payment_status: 'unpaid', client_reference_id: 'u-alice' }), id: 'evt_3' })).status, 200);
  assert.equal(store.subs.get('u-alice'), undefined);
  assert.equal((await webhookPost({ ...checkoutEvent({ client_reference_id: null }), id: 'evt_4' })).status, 200);
});

test('webhook: starter amount maps to starter plan; one-time payments grant ~30 days', async () => {
  await webhookPost({ ...checkoutEvent({ client_reference_id: 'u-alice', amount_subtotal: 9900, mode: 'payment', subscription: null }), id: 'evt_5' });
  const sub = store.subs.get('u-alice');
  assert.equal(sub.plan, 'starter');
  const days = (new Date(sub.current_period_end) - Date.now()) / 86400e3;
  assert.ok(days > 29 && days <= 30.01, String(days));
});

test('expired period (beyond grace) is no longer entitled', async () => {
  store.subs.set('u-alice', { user_id: 'u-alice', plan: 'pro', status: 'active', current_period_end: new Date(Date.now() - 5 * 86400e3).toISOString() });
  assert.equal((await run(msgs)).status, 402);
});
