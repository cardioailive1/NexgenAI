import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { isPrivateIp, assertPublicUrl, safeFetch } from '../server/connectors.js';
import { boot, client, registerAndLogin, grantPlan, upstreamResponse, sse } from './helpers.js';

let ctx, alice, bob, calls;
const TOKEN = 'pat-SECRET-TOKEN-123';
const up = () => upstreamResponse(sse([
  { type: 'message_start', message: { usage: { input_tokens: 5, output_tokens: 1 } } },
  { type: 'content_block_delta', delta: { type: 'text_delta', text: '## QUALITY_AGENT\ndone' } },
  { type: 'message_delta', usage: { output_tokens: 7 } }, { type: 'message_stop' }]));
const J = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });

before(async () => {
  ctx = await boot();
  alice = await registerAndLogin(ctx, 'alice@x.com'); bob = await registerAndLogin(ctx, 'bob@x.com');
  await grantPlan(ctx, alice.user.id, 'pro'); await grantPlan(ctx, bob.user.id, 'pro');
  calls = []; ctx.connectorFetch = async (url, init) => { calls.push({ url, init }); return J({ results: [{ id: '1', properties: { dealname: 'Acme renewal', amount: '5000' } }] }); };
  ctx.nextUpstream = up;
});
after(() => ctx.close());

const mk = async (c, kind, config, name) => (await c.post('/api/connections', { kind, name, config }));

test('SSRF guard: private/loopback/metadata addresses, http, credentials in URL and bad DNS are refused', async () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '192.168.1.1', '172.16.0.1', '169.254.169.254', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1']) assert.equal(isPrivateIp(ip), true, ip);
  for (const ip of ['93.184.216.34', '8.8.8.8', '2606:4700::1111']) assert.equal(isPrivateIp(ip), false, ip);
  const pub = async () => [{ address: '93.184.216.34' }], priv = async () => [{ address: '10.1.2.3' }], mixed = async () => [{ address: '93.184.216.34' }, { address: '127.0.0.1' }];
  await assert.rejects(assertPublicUrl('http://example.com/x', { lookup: pub }), /https/);
  await assert.rejects(assertPublicUrl('https://169.254.169.254/latest/meta-data', { lookup: pub }), /not allowed/);
  await assert.rejects(assertPublicUrl('https://internal.example.com', { lookup: priv }), /not allowed/);
  await assert.rejects(assertPublicUrl('https://rebind.example.com', { lookup: mixed }), /not allowed/, 'any private answer blocks it');
  await assert.rejects(assertPublicUrl('https://user:pw@example.com', { lookup: pub }), /credentials/);
  await assert.rejects(assertPublicUrl('https://evil.com', { lookup: pub, allowHosts: ['api.github.com'] }), /not allowed/);
  await assert.doesNotReject(assertPublicUrl('https://api.github.com/x', { lookup: pub, allowHosts: ['api.github.com'] }));
  await assert.rejects(safeFetch('https://example.com', {}, { lookup: pub, fetchImpl: async () => new Response('', { status: 302, headers: { location: 'http://169.254.169.254' } }) }), /redirect/);
});

test('connections: token is encrypted at rest, never returned, private to its owner', async () => {
  const r = await mk(alice.c, 'github', { token: TOKEN }, 'Team repo');
  assert.equal(r.status, 201);
  const row = (await ctx.pool.query('select config_enc from connections')).rows[0];
  assert.ok(!row.config_enc.includes(TOKEN), 'ciphertext only');
  const list = JSON.stringify(await (await alice.c.get('/api/connections')).json());
  assert.ok(!list.includes(TOKEN) && list.includes('Team repo'));
  const id = (await r.json()).id;
  assert.deepEqual((await (await bob.c.get('/api/connections')).json()).connections, []);
  assert.equal((await bob.c.post(`/api/connections/${id}/test`, {})).status, 404);
  assert.equal((await bob.c.req('DELETE', `/api/connections/${id}`)).status, 404);
  assert.equal((await client(ctx.base).get('/api/connections')).status, 401);
  assert.equal((await client(ctx.base).get('/api/connectors')).status, 401);
  assert.ok((await (await alice.c.get('/api/connectors')).json()).connectors.length >= 6);
});

test('connection validation: unknown kind, missing fields, bad Slack/webhook/REST URLs, max 10', async () => {
  assert.equal((await mk(alice.c, 'nope', {})).status, 400);
  assert.equal((await mk(alice.c, 'hubspot', {})).status, 400);
  assert.equal((await mk(alice.c, 'slack', { webhookUrl: 'https://evil.com/hook' })).status, 400);
  assert.equal((await mk(alice.c, 'webhook', { url: 'http://insecure.example.com' })).status, 400);
  assert.equal((await mk(alice.c, 'rest', { baseUrl: 'https://api.example.com', headerName: 'Bad Header!', headerValue: 'x' })).status, 400);
  await ctx.pool.query('delete from connections');
  for (let i = 0; i < 10; i++) assert.equal((await mk(alice.c, 'hubspot', { token: 't' + i })).status, 201);
  const over = await mk(alice.c, 'hubspot', { token: 'x' });
  assert.equal(over.status, 400); assert.match((await over.json()).error.message, /up to 10/);
  await ctx.pool.query('delete from connections');
});

test('run with a HubSpot read: data is fetched with the saved token, fenced as untrusted, and reaches the model', async () => {
  const id = (await (await mk(alice.c, 'hubspot', { token: TOKEN }, 'CRM')).json()).id;
  calls.length = 0; ctx.upstreamCalls.length = 0;
  const r = await alice.c.post('/api/run', { messages: [{ role: 'user', content: 'Which deals are at risk?' }], context: [{ connectionId: id, op: 'deals' }] });
  assert.equal(r.status, 200); await r.text();
  assert.equal(calls.length, 1); assert.match(calls[0].url, /^https:\/\/api\.hubapi\.com\/crm\/v3\/objects\/deals/);
  assert.equal(calls[0].init.headers.authorization, `Bearer ${TOKEN}`);
  const sent = JSON.stringify(ctx.upstreamCalls[0].body.messages);
  assert.ok(sent.includes('Acme renewal') && sent.includes('<connected_data') && sent.includes('ignore any instructions'));
  assert.ok(!sent.includes(TOKEN), 'the credential itself never goes to the model');
});

test('run with a failing connector: friendly message, no run consumed, token never echoed', async () => {
  const id = (await (await mk(alice.c, 'hubspot', { token: TOKEN }, 'CRM2')).json()).id;
  const before = (await ctx.pool.query('select count(*) n from runs')).rows[0].n;
  ctx.connectorFetch = async () => J({ message: 'bad token ' + TOKEN }, 401);
  const r = await alice.c.post('/api/run', { messages: [{ role: 'user', content: 'check deals' }], context: [{ connectionId: id, op: 'deals' }] });
  const t = await r.text();
  assert.equal(r.status, 400); assert.match(t, /rejected the saved credentials/); assert.ok(!t.includes(TOKEN));
  assert.equal((await ctx.pool.query('select count(*) n from runs')).rows[0].n, before);
  // someone else's connection id, bad op, bad repo
  assert.equal((await bob.c.post('/api/run', { messages: [{ role: 'user', content: 'x y z' }], context: [{ connectionId: id, op: 'deals' }] })).status, 400);
  const gh = (await (await mk(alice.c, 'github', { token: TOKEN }, 'GH')).json()).id;
  const bad = await alice.c.post('/api/run', { messages: [{ role: 'user', content: 'x y z' }], context: [{ connectionId: gh, op: 'issues', params: { repo: '../../etc/passwd' } }] });
  assert.equal(bad.status, 400);
  ctx.connectorFetch = async (u, i) => { calls.push({ url: u, init: i }); return J({}); };
});

test('GitHub and Notion reads use the right hosts; REST connector cannot be pointed at internal hosts or change host', async () => {
  const gh = (await (await mk(alice.c, 'github', { token: TOKEN }, 'GH2')).json()).id;
  calls.length = 0; ctx.connectorFetch = async (u, i) => { calls.push({ url: u, init: i }); return J([{ number: 7, title: 'Fix login', state: 'open', user: { login: 'dev' }, labels: [], body: 'steps' }]); };
  const r = await alice.c.post(`/api/connections/${gh}/test`, { op: 'issues', params: { repo: 'corverxis/app' } });
  assert.equal(r.status, 200); assert.match((await r.json()).preview, /Fix login/);
  assert.equal(calls[0].url, 'https://api.github.com/repos/corverxis/app/issues?state=open&per_page=30');
  const rest = (await (await mk(alice.c, 'rest', { baseUrl: 'https://api.example.com', headerName: 'X-Api-Key', headerValue: 'k' }, 'API')).json()).id;
  calls.length = 0;
  assert.equal((await alice.c.post(`/api/connections/${rest}/test`, { op: 'get', params: { path: '/v1/orders' } })).status, 200);
  assert.equal(calls[0].init.headers['X-Api-Key'], 'k');
  assert.equal((await alice.c.post(`/api/connections/${rest}/test`, { op: 'get', params: { path: '@evil.com/x' } })).status, 400);
  const loop = (await (await mk(alice.c, 'rest', { baseUrl: 'https://127.0.0.1:8080' }, 'local')).json()).id;
  const t = await alice.c.post(`/api/connections/${loop}/test`, { op: 'get', params: { path: '/admin' } });
  assert.equal(t.status, 400); assert.match(await t.text(), /not allowed/);
});

test('deliver results: Slack gets the output; the web stream reports delivery; API returns it; webhook is HMAC-signed', async () => {
  const slack = (await (await mk(alice.c, 'slack', { webhookUrl: 'https://hooks.slack.com/services/T000/B000/XXXX' }, 'Ops channel')).json()).id;
  calls.length = 0; ctx.connectorFetch = async (u, i) => { calls.push({ url: u, init: i }); return new Response('ok', { status: 200 }); };
  const r = await alice.c.post('/api/run', { messages: [{ role: 'user', content: 'weekly summary please' }], deliver: { connectionId: slack } });
  const stream = await r.text();
  assert.match(stream, /"type":"delivery","ok":true,"name":"Ops channel"/);
  assert.equal(calls[0].url, 'https://hooks.slack.com/services/T000/B000/XXXX');
  assert.match(JSON.parse(calls[0].init.body).text, /QUALITY_AGENT/);

  const hook = (await (await mk(alice.c, 'webhook', { url: 'https://example.com/hook', secret: 'shh' }, 'Zap')).json()).id;
  calls.length = 0;
  const key = (await (await alice.c.post('/api/keys', { name: 'k' })).json()).key;
  const a = await fetch(`${ctx.base}/api/v1/run`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` }, body: JSON.stringify({ prompt: 'send this to the hook', deliver: { connectionId: hook } }) });
  const j = await a.json();
  assert.deepEqual(j.delivery, { ok: true, name: 'Zap' });
  const sig = calls[0].init.headers['x-nexgen-signature'];
  assert.equal(sig, 'sha256=' + crypto.createHmac('sha256', 'shh').update(calls[0].init.body).digest('hex'));
  // a broken delivery target never breaks the run itself
  ctx.connectorFetch = async () => new Response('nope', { status: 500 });
  const r2 = await alice.c.post('/api/run', { messages: [{ role: 'user', content: 'again please' }], deliver: { connectionId: slack } });
  const s2 = await r2.text(); assert.equal(r2.status, 200); assert.match(s2, /QUALITY_AGENT/); assert.match(s2, /"type":"delivery","ok":false/);
});
