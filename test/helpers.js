import { newDb } from 'pg-mem';
import pg from 'pg';
import Stripe from 'stripe';
import { createApp } from '../server/app.js';
import { loadConfig } from '../server/config.js';
import { migrate } from '../server/db.js';
import { createStore } from '../server/store.js';
import * as sec from '../server/security.js';

export const APP_SECRET = 'test-secret-'.padEnd(40, 'x');
export const ANTHROPIC_KEY = 'sk-ant-SERVER-SIDE-ONLY';
export const WEBHOOK_SECRET = 'whsec_test_secret';
export const PASSWORD = 'correct horse battery';
export const silent = { info() {}, warn() {}, error() {} };
export const realStripe = new Stripe('sk_test_dummy');

export const sse = (events) => events.map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join('');
export const okStream = sse([
  { type: 'message_start', message: { usage: { input_tokens: 11, output_tokens: 1 } } },
  { type: 'content_block_delta', delta: { type: 'text_delta', text: '## RESEARCH_AGENT\nhello' } },
  { type: 'message_delta', usage: { output_tokens: 42 } },
  { type: 'message_stop' },
]);

export function upstreamResponse(text, { status = 200, json } = {}) {
  if (json) return new Response(JSON.stringify(json), { status, headers: { 'content-type': 'application/json' } });
  const enc = new TextEncoder();
  const chunks = [text.slice(0, 17), text.slice(17, 90), text.slice(90)]; // awkward chunk boundaries on purpose
  return new Response(new ReadableStream({ start(c) { chunks.forEach((x) => c.enqueue(enc.encode(x))); c.close(); } }),
    { status, headers: { 'content-type': 'text/event-stream' } });
}

/** Boot the real app on an ephemeral port with an in-memory Postgres and stubbed externals. */
export async function boot(overrides = {}, { email = true } = {}) {
  // Set TEST_DATABASE_URL to run the suite against a real PostgreSQL (each boot gets its own schema).
  let pool; let dropSchema = async () => {};
  if (process.env.TEST_DATABASE_URL) {
    const schema = 't_' + Math.random().toString(36).slice(2, 10);
    const admin = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL });
    await admin.query(`create schema ${schema}`);
    pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, options: `-c search_path=${schema}` });
    dropSchema = async () => { await pool.end(); await admin.query(`drop schema ${schema} cascade`); await admin.end(); };
  } else {
    const db = newDb();
    const { Pool } = db.adapters.createPg();
    pool = new Pool();
  }
  await migrate(pool, silent);
  const store = createStore(pool);

  const outbox = []; // emails "sent"
  const mailer = {
    enabled: email,
    async sendVerification(to, name, token) { outbox.push({ type: 'verify', to, name, token }); },
    async sendPasswordReset(to, name, token) { outbox.push({ type: 'reset', to, name, token }); },
  };

  const cfg = {
    ...loadConfig({}),
    nodeEnv: 'test',
    paymentsRequired: true,
    anthropicKey: ANTHROPIC_KEY,
    appSecret: APP_SECRET,
    stripeWebhookSecret: WEBHOOK_SECRET,
    emailEnabled: email,
    appUrl: 'https://app.example.com',
    adminEmails: new Set(['boss@x.com']),
    runsPerMinute: 1000,
    rateLimitScale: 1000,
    ...overrides,
  };

  const stripe = {
    webhooks: realStripe.webhooks,
    subscriptions: { retrieve: async () => ({ status: 'active', current_period_end: Math.floor(Date.now() / 1000) + 86400 * 30 }) },
    billingPortal: { sessions: { create: async () => ({ url: 'https://billing.stripe.test/p/abc' }) } },
  };

  const ctx = { store, pool, outbox, cfg, upstreamCalls: [], connectorCalls: [], connectorFetch: async () => new Response('{}', { status: 200 }), nextUpstream: () => upstreamResponse(okStream) };
  const app = createApp({
    cfg, store, stripe, mailer, log: silent,
    connectorDeps: { fetchImpl: async (url, init) => ctx.connectorFetch(url, init), allowInsecure: false, lookup: async () => [{ address: '93.184.216.34' }] },
    fetchImpl: async (url, init) => { ctx.upstreamCalls.push({ url, init, body: JSON.parse(init.body) }); return ctx.nextUpstream(); },
  });
  const server = await new Promise((r) => { const s = app.listen(0, () => r(s)); });
  ctx.base = `http://127.0.0.1:${server.address().port}`;
  ctx.close = async () => { await new Promise((r) => server.close(r)); await dropSchema(); };
  return ctx;
}

/** Tiny cookie-jar HTTP client. */
export function client(base) {
  const jar = {};
  const c = {
    jar,
    async req(method, path, body, headers = {}) {
      const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
      const res = await fetch(base + path, {
        method,
        headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(cookie ? { cookie } : {}), ...headers },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      for (const sc of res.headers.getSetCookie()) {
        const [pair] = sc.split(';'); const i = pair.indexOf('=');
        const name = pair.slice(0, i); const val = pair.slice(i + 1);
        if (/Max-Age=0|Expires=Thu, 01 Jan 1970/i.test(sc) || val === '') delete jar[name]; else jar[name] = val;
      }
      c.last = res;
      return res;
    },
    get: (p, h) => c.req('GET', p, undefined, h),
    post: (p, b = {}, h) => c.req('POST', p, b, h),
    patch: (p, b = {}, h) => c.req('PATCH', p, b, h),
  };
  return c;
}

/** Sign up, verify by "email", log in. Returns { c, user }. */
export async function registerAndLogin(ctx, email, { name = 'Test User', password = PASSWORD } = {}) {
  const c = client(ctx.base);
  const r = await c.post('/api/auth/signup', { name, email, password });
  if (![201, 202].includes(r.status)) throw new Error('signup failed ' + r.status + ' ' + await r.text());
  if (ctx.cfg.emailEnabled) {
    const mail = [...ctx.outbox].reverse().find((m) => m.type === 'verify' && m.to === email);
    const v = await c.post('/api/auth/verify-email', { token: mail.token });
    if (v.status !== 200) throw new Error('verify failed');
    const l = await c.post('/api/auth/login', { email, password });
    if (l.status !== 200) throw new Error('login failed ' + l.status);
  }
  const me = await (await c.get('/api/me')).json();
  return { c, user: me.user };
}

export const grantPlan = (ctx, userId, plan = 'pro') => ctx.store.upsertSubscription({
  user_id: userId, plan, status: 'active', source: 'admin', current_period_end: new Date(Date.now() + 86400e3).toISOString(),
});

export const totpNow = (secret) => sec.totpAt(secret, Math.floor(Date.now() / 30000));
export const totpNext = (secret) => sec.totpAt(secret, Math.floor(Date.now() / 30000) + 1);
export { sec };
