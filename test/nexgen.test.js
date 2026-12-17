import { test } from 'node:test';
import assert from 'node:assert/strict';
import { nexgenToAnthropic } from '../server/nexgen.js';

const stream = (text, cuts = [9, 41]) => {
  const enc = new TextEncoder(); const parts = []; let p = 0;
  for (const c of [...cuts, text.length]) { parts.push(text.slice(p, c)); p = c; }
  return new ReadableStream({ start(c) { parts.forEach((x) => x && c.enqueue(enc.encode(x))); c.close(); } });
};
const collect = async (rs) => { const r = rs.getReader(); const d = new TextDecoder(); let o = ''; for (;;) { const x = await r.read(); if (x.done) return o; o += d.decode(x.value); } };

test('NexGen delta/done stream becomes Anthropic-style events', async () => {
  const src = 'event: delta\ndata: {"content":"Hello ","id":"x"}\n\nevent: delta\ndata: {"content":"world"}\n\nevent: done\ndata: {"id":"x","tokens":42,"latency_ms":5}\n\n';
  const out = await collect(nexgenToAnthropic(stream(src)));
  assert.match(out, /"text":"Hello "/);
  assert.match(out, /"text":"world"/);
  assert.match(out, /"output_tokens":42/);
  assert.ok(out.indexOf('message_start') < out.indexOf('content_block_delta') && out.endsWith('"type":"message_stop"}\n\n'));
});

test('NexGen error event and truncated stream become error events', async () => {
  const a = await collect(nexgenToAnthropic(stream('event: error\ndata: {"error":"boom"}\n\n')));
  assert.match(a, /event: error/);
  const b = await collect(nexgenToAnthropic(stream('event: delta\ndata: {"content":"hi"}\n\n')));
  assert.match(b, /event: error/);
});

import { boot, client, registerAndLogin, grantPlan, upstreamResponse } from './helpers.js';

test('/api/run routes through NexGen when only NexGen is configured', async () => {
  const ctx = await boot({ anthropicKey: '', nexgenKey: 'nxg-TEST', nexgenBaseUrl: 'https://nexgen.test' });
  try {
    const u = await registerAndLogin(ctx, 'ng@x.com');
    await grantPlan(ctx, u.user.id, 'pro');
    ctx.nextUpstream = () => upstreamResponse('event: delta\ndata: {"content":"## RESEARCH_AGENT\\nhi"}\n\nevent: done\ndata: {"tokens":7}\n\n');
    const r = await u.c.post('/api/run', { messages: [{ role: 'user', content: 'go' }] });
    const body = await r.text();
    assert.equal(r.status, 200);
    assert.match(body, /RESEARCH_AGENT/);
    assert.match(body, /message_stop/);
    const call = ctx.upstreamCalls.at(-1);
    assert.equal(call.url, 'https://nexgen.test/v1/chat/stream');
    assert.equal(call.init.headers['x-api-key'], 'nxg-TEST');
    assert.ok(!body.includes('nxg-'));
  } finally { await ctx.close(); }
});

test('payment wall off: signed-in users are entitled; on: they are blocked', async () => {
  const off = await boot({ paymentsRequired: false });
  try {
    const u = await registerAndLogin(off, 'free@x.com');
    const me = await (await u.c.get('/api/me')).json();
    assert.deepEqual([me.paid, me.plan], [true, 'pro']);
    const r = await u.c.post('/api/run', { messages: [{ role: 'user', content: 'go' }] });
    assert.equal(r.status, 200); await r.text();
  } finally { await off.close(); }
  const on = await boot({ paymentsRequired: true });
  try {
    const u = await registerAndLogin(on, 'free2@x.com');
    assert.equal((await u.c.post('/api/run', { messages: [{ role: 'user', content: 'go' }] })).status, 402);
  } finally { await on.close(); }
});


test('nxr_sk_ keys use the console endpoint and its JSON reply is streamed to the UI', async () => {
  const ctx = await boot({ anthropicKey: '', nexgenKey: 'nxr_sk_TEST', nexgenBaseUrl: 'https://nexgen.test' });
  try {
    const u = await registerAndLogin(ctx, 'con@x.com'); await grantPlan(ctx, u.user.id, 'pro');
    ctx.nextUpstream = () => new Response(JSON.stringify({ content: [{ text: '## RESEARCH_AGENT\nhi there' }], usage: { input_tokens: 5, output_tokens: 9 } }), { status: 200, headers: { 'content-type': 'application/json' } });
    const r = await u.c.post('/api/run', { messages: [{ role: 'user', content: 'go' }] });
    const body = await r.text();
    assert.equal(r.status, 200);
    assert.match(body, /hi there/); assert.match(body, /message_stop/);
    const call = ctx.upstreamCalls.at(-1);
    assert.equal(call.url, 'https://nexgen.test/v1/console/chat/completions');
    assert.equal(call.init.headers['x-api-key'], 'nxr_sk_TEST');
    // NexGen errors (string body, e.g. no credits) never reach the customer
    ctx.nextUpstream = () => new Response(JSON.stringify({ error: 'This organization has no remaining credit balance.' }), { status: 402 });
    const e = await u.c.post('/api/run', { messages: [{ role: 'user', content: 'go' }] });
    const eb = await e.text();
    assert.equal(e.status, 503); assert.ok(eb.includes('support@corverxis.com')); assert.ok(!/credit|balance/i.test(eb));
  } finally { await ctx.close(); }
});

test('run history: saved per user server-side, private, deletable', async () => {
  const ctx = await boot({ paymentsRequired: false });
  try {
    const a = await registerAndLogin(ctx, 'ha@x.com');
    const b = await registerAndLogin(ctx, 'hb@x.com');
    const r = await a.c.post('/api/run', { messages: [{ role: 'user', content: 'Plan my launch' }] });
    await r.text(); await new Promise((x) => setTimeout(x, 60));
    const list = await (await a.c.get('/api/history')).json();
    assert.equal(list.items.length, 1);
    assert.equal(list.items[0].query, 'Plan my launch');
    const one = await (await a.c.get('/api/history/' + list.items[0].id)).json();
    assert.match(one.content, /RESEARCH_AGENT/);
    assert.equal((await b.c.get('/api/history/' + list.items[0].id)).status, 404);   // other users can't read it
    assert.deepEqual((await (await b.c.get('/api/history')).json()).items, []);
    assert.equal((await b.c.req('DELETE', '/api/history/' + list.items[0].id)).status, 404);
    assert.equal((await a.c.req('DELETE', '/api/history/' + list.items[0].id)).status, 200);
    assert.deepEqual((await (await a.c.get('/api/history')).json()).items, []);
    const anon = client(ctx.base);
    assert.equal((await anon.get('/api/history')).status, 401);
  } finally { await ctx.close(); }
});

const CONSOLE_OK = () => new Response(JSON.stringify({ content: [{ text: '## RESEARCH_AGENT\nsourced' }], usage: {} }), { status: 200, headers: { 'content-type': 'application/json' } });
const bodyOf = (call) => JSON.parse(call.init.body);

test('web search: off by default; on when enabled (flag + note), and the public config only says so after it worked', async () => {
  const off = await boot({ paymentsRequired: false, anthropicKey: '', nexgenKey: 'nxr_sk_T', nexgenBaseUrl: 'https://n.test' });
  try {
    const u = await registerAndLogin(off, 'ws0@x.com'); off.nextUpstream = CONSOLE_OK;
    await (await u.c.post('/api/run', { messages: [{ role: 'user', content: 'go' }] })).text();
    assert.equal(bodyOf(off.upstreamCalls.at(-1)).web_search, undefined);
  } finally { await off.close(); }

  const on = await boot({ paymentsRequired: false, anthropicKey: '', nexgenKey: 'nxr_sk_T', nexgenBaseUrl: 'https://n.test', nexgenWebSearch: true });
  try {
    const u = await registerAndLogin(on, 'ws1@x.com'); on.nextUpstream = CONSOLE_OK;
    assert.equal((await (await fetch(`${on.base}/api/auth/config`)).json()).webSearch, false, 'not claimed before it has worked');
    await (await u.c.post('/api/run', { messages: [{ role: 'user', content: 'latest news?' }] })).text();
    const b = bodyOf(on.upstreamCalls.at(-1));
    assert.equal(b.web_search, true);
    assert.match(b.system, /Web search is available/);
    assert.equal((await (await fetch(`${on.base}/api/auth/config`)).json()).webSearch, true);
  } finally { await on.close(); }
});

test('web search: if the NexGen service cannot search, the run still succeeds without it', async () => {
  const ctx = await boot({ paymentsRequired: false, anthropicKey: '', nexgenKey: 'nxr_sk_T', nexgenBaseUrl: 'https://n.test', nexgenWebSearch: true });
  try {
    const u = await registerAndLogin(ctx, 'ws2@x.com');
    let n = 0;
    ctx.nextUpstream = () => (n++ === 0
      ? new Response(JSON.stringify({ error: 'Web search is not set up on this server yet.', code: 'web_search_unavailable' }), { status: 503 })
      : CONSOLE_OK());
    const r = await u.c.post('/api/run', { messages: [{ role: 'user', content: 'go' }] });
    const body = await r.text();
    assert.equal(r.status, 200); assert.match(body, /sourced/);
    assert.equal(bodyOf(ctx.upstreamCalls.at(-2)).web_search, true);
    assert.equal(bodyOf(ctx.upstreamCalls.at(-1)).web_search, undefined);
    assert.equal((await (await fetch(`${ctx.base}/api/auth/config`)).json()).webSearch, false);
    // later runs don't keep retrying search
    ctx.nextUpstream = CONSOLE_OK;
    await (await u.c.post('/api/run', { messages: [{ role: 'user', content: 'again' }] })).text();
    assert.equal(bodyOf(ctx.upstreamCalls.at(-1)).web_search, undefined);
  } finally { await ctx.close(); }
});
