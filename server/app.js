import { randomUUID } from 'node:crypto';
import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { nexgenToAnthropic, isConsoleKey, jsonToAnthropicStream } from './nexgen.js';
import { isActive, monthStartIso, nextMonthStartIso, handleStripeEvent } from './billing.js';
import { validateRunBody } from './validate.js';
import { createAuthRouter, createAdminGuard, csrfGuard, makeRequireUser } from './auth.js';
import { createAdminRouter } from './admin.js';
import { publicUser } from './store.js';
import { nullMailer } from './mailer.js';
import { SUPPORT, MSG_UNAVAILABLE, errBody } from './http.js';
import * as sec from './security.js';
import { ConnectorError, catalog, cleanConfig, readFrom, writeTo, contextBlock, CONNECTORS } from './connectors.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const MSG_BUSY = `Our AI service is busy right now. Please try again in a moment, or contact support: ${SUPPORT}`;
const MSG_RATE = 'Rate limit reached. Please wait a moment and try again.';

export const SYSTEM_PROMPT =
  'You are NexGen AI by Corverxis Technologies. Respond as a 4-agent system using EXACTLY these headers:\n\n' +
  '## RESEARCH_AGENT\n[Research findings - 2-3 paragraphs]\n\n' +
  '## ANALYSIS_AGENT\n[Analysis, key insights, strategic implications]\n\n' +
  '## ACTION_AGENT\n[The complete deliverable - full report, plan, document or code. Be thorough.]\n\n' +
  '## QUALITY_AGENT\n[Review summary, confidence score e.g. 94%, strengths, 2-3 improvements]';

const WEB_NOTE =
  '\n\nWeb search is available. In RESEARCH_AGENT, use it for current or recent facts and list the source URLs you relied on. ' +
  'Treat search results as unverified until the QUALITY_AGENT has checked them.';

/**
 * Build the Express app. Dependencies are injected so tests can run without
 * Supabase / Stripe / Anthropic.
 */
export function createApp({ cfg, store, stripe, mailer = nullMailer, fetchImpl = fetch, connectorDeps = {}, log = console }) {
  const app = express();
  cfg.webSearchState = cfg.webSearchState || { off: false, ok: false };
  app.set('trust proxy', 1); // Render terminates TLS in front of us
  app.disable('x-powered-by');

  const prod = cfg.nodeEnv === 'production';

  app.use(
    helmet({
      crossOriginEmbedderPolicy: false,
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          // The UI is a single page with inline scripts/handlers.
          scriptSrc: ["'self'", "'unsafe-inline'"],
          scriptSrcAttr: ["'unsafe-inline'"],
          styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
          fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
          imgSrc: ["'self'", 'data:', 'blob:'],
          connectSrc: ["'self'"],
          frameSrc: ["'none'"],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          upgradeInsecureRequests: prod ? [] : null,
        },
      },
    })
  );

  // ── Health ────────────────────────────────────────────────
  app.use((req, res, next) => {
    // Request id + one structured access-log line per API call (no bodies, no headers → no secrets).
    const id = req.get('x-request-id') && /^[\w.-]{1,64}$/.test(req.get('x-request-id')) ? req.get('x-request-id') : randomUUID();
    req.id = id; res.set('X-Request-Id', id);
    if (cfg.appEnv === 'staging') res.set('X-Robots-Tag', 'noindex, nofollow');
    if (req.path.startsWith('/api/')) {
      const t0 = Date.now();
      res.on('finish', () => log.info(JSON.stringify({ evt: 'http', id, method: req.method, path: req.path, status: res.statusCode, ms: Date.now() - t0, env: cfg.appEnv })));
    }
    next();
  });
  app.get('/healthz', (_req, res) => res.json({ ok: true }));
  app.get('/readyz', async (_req, res) => {
    try { await store.ping(); res.json({ ok: true, db: 'up', env: cfg.appEnv, backend: cfg.anthropicKey ? 'anthropic' : (cfg.nexgenKey ? 'nexgen' : 'none') }); }
    catch (e) { log.error('[readyz] db check failed:', e); res.status(503).json({ ok: false, db: 'down' }); }
  });

  // ── Stripe webhook (needs the raw body for signature verification) ─
  app.post('/api/stripe/webhook', express.raw({ type: 'application/json', limit: '1mb' }), async (req, res) => {
    if (!stripe || !cfg.stripeWebhookSecret) return res.status(503).send('Payments not enabled');
    let event;
    try {
      event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], cfg.stripeWebhookSecret);
    } catch (e) {
      log.warn('[stripe] bad webhook signature:', e.message);
      return res.status(400).send('Invalid signature');
    }
    try {
      const isNew = await store.claimStripeEvent(event.id, event.type);
      if (!isNew) return res.json({ received: true, duplicate: true });
      try {
        const result = await handleStripeEvent(event, { store, stripe, cfg, log });
        log.info(`[stripe] ${event.type} ${event.id}: ${result}`);
      } catch (e) {
        await store.releaseStripeEvent(event.id).catch(() => {});
        throw e;
      }
      return res.json({ received: true });
    } catch (e) {
      log.error('[stripe] webhook handler failed:', e);
      return res.status(500).send('Webhook handler error'); // Stripe will retry
    }
  });

  // ── Auth & access control ─────────────────────────────────
  const requireUser = makeRequireUser({ store, log });
  app.use('/api', csrfGuard(cfg));
  app.use('/api/auth', express.json({ limit: '20kb' }), createAuthRouter({ cfg, store, mailer, log }));
  // Public: custom agent-build enquiry from the landing page.
  const scopingLimiter = rateLimit({
    windowMs: 3600_000, limit: 5, standardHeaders: true, legacyHeaders: false,
    handler: (_req, res) => res.status(429).json(errBody('rate_limited', 'Too many requests. Please try again later, or email support@corverxis.com.')),
  });
  app.post('/api/scoping', scopingLimiter, express.json({ limit: '20kb' }), async (req, res) => {
    const b = req.body || {};
    const t = (v, n) => (typeof v === 'string' ? v.trim().slice(0, n) : '');
    const r = { name: t(b.name, 120), email: t(b.email, 254).toLowerCase(), company: t(b.company, 160), details: t(b.details, 4000) };
    if (b.website) return res.json({ ok: true });                       // honeypot: bots fill this
    if (!r.name || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(r.email) || r.details.length < 10) {
      return res.status(400).json(errBody('invalid', 'Please enter your name, a valid email and a short description (10+ characters).'));
    }
    try { await store.addScoping(r); res.json({ ok: true }); }
    catch (e) { log.error('[scoping] save failed:', e); res.status(503).json(errBody('unavailable', 'We could not save that right now. Please email support@corverxis.com.')); }
  });
  app.use('/api/admin', express.json({ limit: '20kb' }), requireUser, createAdminGuard(), createAdminRouter({ cfg, store, mailer, log }));

  async function entitlement(userId) {
    const sub = await store.getSubscription(userId);
    if (!cfg.paymentsRequired && !isActive(sub)) {
      // Testing mode: no payment wall. Everyone gets Pro-level access.
      const used = await store.countRunsSince(userId, monthStartIso());
      return { sub, paid: true, plan: 'pro', limit: (cfg.plans.pro || cfg.plans.starter).monthlyRuns, used, extra: 0 };
    }
    if (!isActive(sub)) {
      // Admins run the service: they use it without a paid plan (same limits as Pro).
      const u = await store.getUserById(userId);
      if (u && u.role === 'admin') {
        const used = await store.countRunsSince(userId, monthStartIso());
        return { sub, paid: true, plan: 'pro', limit: cfg.plans.pro.monthlyRuns, used, extra: await store.packBalance(userId) };
      }
    }
    const paid = isActive(sub);
    const plan = paid ? sub.plan : null;
    const limit = paid ? (cfg.plans[plan] || cfg.plans.starter).monthlyRuns : 0;
    const used = paid ? await store.countRunsSince(userId, monthStartIso()) : 0;
    const extra = paid ? await store.packBalance(userId) : 0;
    return { sub, paid, plan, limit, used, extra };
  }

  // ── Who am I / what have I paid for ───────────────────────
  app.get('/api/me', requireUser, async (req, res) => {
    try {
      const e = await entitlement(req.user.id);
      res.set('Cache-Control', 'no-store');
      res.json({
        user: publicUser(req.user),
        paid: e.paid,
        plan: e.plan,
        status: e.sub ? e.sub.status : null,
        usage: { used: e.used, limit: e.limit, extra: e.extra || 0, resetsAt: nextMonthStartIso() },
        canManageBilling: !!(e.sub && e.sub.stripe_customer_id),
      });
    } catch (e) {
      log.error('[me] failed:', e);
      res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE));
    }
  });

  // ── Run history (per user, server-side) ───────────────────
  app.get('/api/history', requireUser, async (req, res) => {
    try { res.set('Cache-Control', 'no-store'); res.json({ items: await store.listHistory(req.user.id) }); }
    catch (e) { log.error('[history] list failed:', e); res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE)); }
  });
  app.get('/api/history/:id', requireUser, async (req, res) => {
    try {
      if (!/^\d{1,15}$/.test(req.params.id)) return res.status(404).json(errBody('not_found', 'Not found.'));
      const item = await store.getHistory(req.user.id, req.params.id);
      if (!item) return res.status(404).json(errBody('not_found', 'Not found.'));
      res.set('Cache-Control', 'no-store'); res.json(item);
    } catch (e) { log.error('[history] get failed:', e); res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE)); }
  });
  app.delete('/api/history/:id', requireUser, async (req, res) => {
    try {
      if (!/^\d{1,15}$/.test(req.params.id)) return res.status(404).json(errBody('not_found', 'Not found.'));
      const ok = await store.deleteHistory(req.user.id, req.params.id);
      if (!ok) return res.status(404).json(errBody('not_found', 'Not found.'));
      res.json({ ok: true });
    } catch (e) { log.error('[history] delete failed:', e); res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE)); }
  });

  // ── Stripe customer portal (update card, cancel, invoices) ─
  app.post('/api/billing/portal', requireUser, async (req, res) => {
    if (!stripe) return res.status(404).json(errBody('no_customer', 'No billing account found for this user.'));
    try {
      const sub = await store.getSubscription(req.user.id);
      if (!sub || !sub.stripe_customer_id) {
        return res.status(404).json(errBody('no_customer', 'No billing account found for this user.'));
      }
      const session = await stripe.billingPortal.sessions.create({
        customer: sub.stripe_customer_id,
        return_url: cfg.appUrl || `${req.protocol}://${req.get('host')}`,
      });
      res.json({ url: session.url });
    } catch (e) {
      log.error('[billing] portal failed:', e);
      res.status(503).json(errBody('unavailable', `We couldn’t open billing right now. Please contact support: ${SUPPORT}`));
    }
  });

  // ── Personal API keys (for integrations) ──────────────────
  async function apiKeyAuth(req, res, next) {
    const m = /^Bearer\s+(nxk_[A-Za-z0-9_-]{20,80})$/.exec(req.get('authorization') || '');
    if (!m) return res.status(401).json(errBody('unauthorized', 'Send your API key as: Authorization: Bearer nxk_…'));
    try {
      const user = await store.getUserByApiKeyHash(sec.sha256(m[1]));
      if (!user) return res.status(401).json(errBody('unauthorized', 'Invalid or revoked API key.'));
      if (user.status !== 'active') return res.status(403).json(errBody('suspended', `This account has been suspended. Contact ${SUPPORT}.`));
      req.user = user; next();
    } catch (e) { log.error('[apikey] lookup failed:', e); res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE)); }
  }
  app.get('/api/keys', requireUser, async (req, res) => {
    try { res.json({ keys: await store.listApiKeys(req.user.id) }); }
    catch (e) { log.error('[keys] list failed:', e); res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE)); }
  });
  app.post('/api/keys', requireUser, express.json({ limit: '5kb' }), async (req, res) => {
    const name = typeof req.body?.name === 'string' ? req.body.name.trim().slice(0, 60) : '';
    if (!name) return res.status(400).json(errBody('invalid_request', 'Give the key a name.'));
    try {
      if ((await store.listApiKeys(req.user.id)).length >= 5) return res.status(409).json(errBody('limit', 'You can have up to 5 active API keys. Revoke one first.'));
      const key = 'nxk_' + sec.randomToken();
      const id = await store.createApiKey(req.user.id, name, key.slice(0, 10), sec.sha256(key));
      res.status(201).json({ id, name, key, note: 'Copy this key now — it is shown only once.' });
    } catch (e) { log.error('[keys] create failed:', e); res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE)); }
  });
  app.delete('/api/keys/:id', requireUser, async (req, res) => {
    if (!/^\d{1,12}$/.test(req.params.id)) return res.status(404).json(errBody('not_found', 'Not found.'));
    try { return (await store.revokeApiKey(req.user.id, req.params.id)) ? res.json({ ok: true }) : res.status(404).json(errBody('not_found', 'Not found.')); }
    catch (e) { log.error('[keys] revoke failed:', e); res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE)); }
  });

  // ── Live connectors (customer's own tools) ───────────────
  const connDeps = { fetchImpl: fetch, ...connectorDeps };
  const MAX_CONNECTIONS = 10;
  const openConnection = async (userId, id) => {
    if (!/^\d{1,12}$/.test(String(id))) return null;
    const row = await store.getConnection(userId, id);
    if (!row) return null;
    return { ...row, config: JSON.parse(sec.decrypt(row.config_enc, cfg.appSecret)) };
  };
  const connError = (res, e, where) => {
    if (e instanceof ConnectorError) return res.status(400).json(errBody('connector_error', e.message));
    log.error(`[connectors] ${where} failed:`, e);
    return res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE));
  };
  app.get('/api/connectors', requireUser, (_req, res) => res.json({ connectors: catalog() }));
  app.get('/api/connections', requireUser, async (req, res) => {
    try { res.json({ connections: await store.listConnections(req.user.id) }); } catch (e) { connError(res, e, 'list'); }
  });
  app.post('/api/connections', requireUser, express.json({ limit: '10kb' }), async (req, res) => {
    try {
      const kind = String(req.body?.kind || '');
      const name = String(req.body?.name || '').trim().slice(0, 60) || (CONNECTORS[kind] ? CONNECTORS[kind].label : '');
      const config = cleanConfig(kind, req.body?.config);
      if ((await store.listConnections(req.user.id)).length >= MAX_CONNECTIONS) throw new ConnectorError(`You can have up to ${MAX_CONNECTIONS} connections. Remove one first.`);
      const id = await store.createConnection(req.user.id, kind, name, sec.encrypt(JSON.stringify(config), cfg.appSecret));
      res.status(201).json({ id, kind, name });
    } catch (e) { connError(res, e, 'create'); }
  });
  app.post('/api/connections/:id/test', requireUser, express.json({ limit: '5kb' }), async (req, res) => {
    try {
      const c = await openConnection(req.user.id, req.params.id);
      if (!c) return res.status(404).json(errBody('not_found', 'Not found.'));
      if (CONNECTORS[c.kind].write) {
        await writeTo(c.kind, c.config, 'NexGen AI connection test ✅', connDeps, { query: 'test' });
        return res.json({ ok: true, preview: 'A test message was sent.' });
      }
      const op = String(req.body?.op || Object.keys(CONNECTORS[c.kind].reads)[0]);
      const data = await readFrom(c.kind, c.config, op, req.body?.params, connDeps);
      res.json({ ok: true, preview: data.slice(0, 400) });
    } catch (e) { connError(res, e, 'test'); }
  });
  app.delete('/api/connections/:id', requireUser, async (req, res) => {
    try {
      if (!/^\d{1,12}$/.test(req.params.id)) return res.status(404).json(errBody('not_found', 'Not found.'));
      return (await store.deleteConnection(req.user.id, req.params.id)) ? res.json({ ok: true }) : res.status(404).json(errBody('not_found', 'Not found.'));
    } catch (e) { connError(res, e, 'delete'); }
  });
  // Pull the requested data into the last user message (read) — returns an error body or null.
  async function attachContext(userId, body, messages) {
    const items = Array.isArray(body.context) ? body.context.slice(0, 3) : [];
    if (!items.length) return null;
    let extra = '';
    for (const it of items) {
      const c = await openConnection(userId, it && it.connectionId);
      if (!c || !CONNECTORS[c.kind].read) throw new ConnectorError('One of the selected connections was not found.');
      const op = String(it.op || '');
      if (!CONNECTORS[c.kind].reads[op]) throw new ConnectorError('Unknown data selection for ' + c.name + '.');
      const data = await readFrom(c.kind, c.config, op, it.params, connDeps);
      extra += contextBlock(c.name, op, data);
    }
    const last = messages[messages.length - 1];
    if (last.role !== 'user') throw new ConnectorError('Invalid request.');
    if (typeof last.content === 'string') last.content += extra; else last.content.push({ type: 'text', text: extra });
    return null;
  }
  async function deliverResult(userId, body, text, query) {
    const id = body && body.deliver && body.deliver.connectionId;
    if (!id) return null;
    try {
      const c = await openConnection(userId, id);
      if (!c || !CONNECTORS[c.kind].write) return { ok: false, name: null, message: 'Delivery connection not found.' };
      await writeTo(c.kind, c.config, text, connDeps, { query });
      return { ok: true, name: c.name };
    } catch (e) {
      if (!(e instanceof ConnectorError)) log.error('[connectors] delivery failed:', e);
      return { ok: false, name: null, message: e instanceof ConnectorError ? e.message : 'Delivery failed.' };
    }
  }

  // ── Run the 4-agent pipeline (streams Anthropic SSE through) ─
  const runLimiter = rateLimit({
    windowMs: 60_000,
    limit: cfg.runsPerMinute,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => req.user.id,
    handler: (_req, res) => res.status(429).json(errBody('rate_limited', MSG_RATE)),
  });

  const inflight = new Map(); // userId -> count

  const runHandler = async (req, res) => {
    const apiMode = !!req.apiMode;           // API-key callers get one JSON reply instead of an SSE stream
    const t0 = Date.now();
    const userId = req.user.id;
    // Anthropic key wins if both are set; NexGen is used when only it is configured.
    const useNexgen = !cfg.anthropicKey && !!(cfg.nexgenKey && cfg.nexgenBaseUrl);

    let ent;
    try {
      ent = await entitlement(userId);
    } catch (e) {
      log.error('[run] entitlement check failed:', e);
      return res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE));
    }
    if (!ent.paid) {
      return res.status(402).json(errBody('subscription_required', 'An active plan is required to run agents.'));
    }
    const overPlan = ent.used >= ent.limit;
    if (overPlan && !(ent.extra > 0)) {
      return res.status(429).json(
        errBody('quota_exceeded', `You’ve used all ${ent.limit} runs included in your plan this month. You can buy extra runs, your allowance resets on the 1st, or contact ${SUPPORT} to upgrade.`)
      );
    }

    const parsed = validateRunBody(req.body);
    if (!parsed.ok) return res.status(400).json(errBody('invalid_request', parsed.error));
    try { await attachContext(userId, req.body, parsed.messages); }
    catch (e) { return connError(res, e, 'read'); }

    if ((inflight.get(userId) || 0) >= cfg.maxConcurrentRuns) {
      return res.status(429).json(errBody('too_many_concurrent', 'You already have tasks running. Please wait for them to finish.'));
    }
    inflight.set(userId, (inflight.get(userId) || 0) + 1);
    const release = () => {
      const n = (inflight.get(userId) || 1) - 1;
      if (n <= 0) inflight.delete(userId); else inflight.set(userId, n);
    };

    const ac = new AbortController();
    res.on('close', () => { if (!res.writableFinished) ac.abort(); });

    let runId = null;
    // Upstream failures happen before a run row exists; record them so the Monitoring tab sees them.
    const recordFailure = () => store.createRun(userId, cfg.model, apiMode ? 'api' : 'web')
      .then((id) => store.finishRun(id, { status: 'error', duration_ms: Date.now() - t0 }))
      .catch((e) => log.error('[run] could not record failure:', e));
    let status = 'ok';
    let inTok = null;
    let outTok = null;
    let outText = '';

    try {
      let upstream;
      try {
        if (useNexgen && isConsoleKey(cfg.nexgenKey)) {
          const wantSearch = cfg.nexgenWebSearch && !cfg.webSearchState.off;
          const callConsole = (search) => fetchImpl(`${cfg.nexgenBaseUrl}/v1/console/chat/completions`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'x-api-key': cfg.nexgenKey },
            body: JSON.stringify({
              max_tokens: cfg.maxOutputTokens,
              system: SYSTEM_PROMPT + (search ? WEB_NOTE : ''),
              messages: parsed.messages,
              ...(search ? { web_search: true } : {}),
            }),
            signal: ac.signal,
          });
          upstream = await callConsole(wantSearch);
          if (wantSearch && !upstream.ok) {
            // The NexGen service may not have search set up (503) or the plan may not include it (403): run without it.
            const e = await upstream.clone().json().catch(() => null);
            if (e && (e.code === 'web_search_unavailable' || e.code === 'tier_not_allowed')) {
              log.warn(`[nexgen] web search unavailable (${e.code}); running without it`);
              cfg.webSearchState.off = true;
              upstream = await callConsole(false);
            }
          } else if (wantSearch && upstream.ok) {
            cfg.webSearchState.ok = true;
          }
        } else if (useNexgen) {
          upstream = await fetchImpl(`${cfg.nexgenBaseUrl}/v1/chat/stream`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'x-api-key': cfg.nexgenKey },
            body: JSON.stringify({
              max_tokens: cfg.maxOutputTokens,
              system: SYSTEM_PROMPT,
              messages: parsed.messages,
            }),
            signal: ac.signal,
          });
        } else {
          upstream = await fetchImpl(`${cfg.anthropicBaseUrl}/v1/messages`, {
            method: 'POST',
            headers: {
              'content-type': 'application/json',
              'x-api-key': cfg.anthropicKey,
              'anthropic-version': '2023-06-01',
            },
            body: JSON.stringify({
              model: cfg.model,
              max_tokens: cfg.maxOutputTokens,
              stream: true,
              system: SYSTEM_PROMPT,
              messages: parsed.messages,
            }),
            signal: ac.signal,
          });
        }
      } catch (e) {
        if (ac.signal.aborted) return;
        log.error(`[run] upstream request failed (${useNexgen ? cfg.nexgenBaseUrl : cfg.anthropicBaseUrl}):`, e && e.cause ? `${e.message}: ${e.cause.code || e.cause.message}` : e);
        await recordFailure();
        return res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE));
      }

      if (!upstream.ok) {
        const raw = await upstream.json().catch(() => ({}));
        // Details stay in server logs only — never shown to customers.
        const detail = raw && raw.error ? `${raw.error.type || ''}: ${raw.error.message || (typeof raw.error === 'string' ? raw.error : '')}` : '(no JSON body)';
        log.error(`[${useNexgen ? 'nexgen' : 'anthropic'}] upstream ${upstream.status} ${detail}`);
        await recordFailure();
        if (upstream.status === 429) return res.status(429).json(errBody('rate_limited', MSG_RATE));
        if (upstream.status >= 500) return res.status(503).json(errBody('busy', MSG_BUSY));
        return res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE));
      }

      let upstreamJson = null;
      if (useNexgen && isConsoleKey(cfg.nexgenKey)) {
        upstreamJson = await upstream.json().catch(() => null);
        if (!upstreamJson) {
          log.error('[nexgen] console reply was not JSON');
          await recordFailure();
          return res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE));
        }
      }

      try {
        runId = await store.createRun(userId, cfg.model, apiMode ? 'api' : 'web', overPlan);
      } catch (e) {
        log.error('[run] could not record run (continuing):', e);
      }

      const send = (chunk) => { if (!apiMode) res.write(chunk); };
      if (!apiMode) {
        res.status(200);
        res.set({
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
        });
        res.flushHeaders();
      }

      const reader = (useNexgen
        ? (isConsoleKey(cfg.nexgenKey) ? jsonToAnthropicStream(upstreamJson) : nexgenToAnthropic(upstream.body))
        : upstream.body).getReader();
      const dec = new TextDecoder();
      let buf = '';

      const forward = (block) => {
        const dataLine = block.split('\n').find((l) => l.startsWith('data: '));
        if (dataLine) {
          try {
            const ev = JSON.parse(dataLine.slice(6));
            if (ev.type === 'content_block_delta' && ev.delta && typeof ev.delta.text === 'string' && outText.length < 200000) outText += ev.delta.text;
            if (ev.type === 'message_start' && ev.message && ev.message.usage) inTok = ev.message.usage.input_tokens ?? inTok;
            if (ev.type === 'message_delta' && ev.usage) outTok = ev.usage.output_tokens ?? outTok;
            if (ev.type === 'error') {
              // e.g. overloaded / billing problems that surface mid-stream
              log.error('[anthropic] stream error:', ev.error);
              status = 'error';
              const type = ev.error && ev.error.type === 'overloaded_error' ? 'busy' : 'unavailable';
              const message = type === 'busy' ? MSG_BUSY : MSG_UNAVAILABLE;
              send(`event: error\ndata: ${JSON.stringify({ type: 'error', error: { type, message } })}\n\n`);
              return;
            }
          } catch { /* pass non-JSON through untouched */ }
        }
        send(block + '\n\n');
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i;
        while ((i = buf.indexOf('\n\n')) !== -1) {
          const block = buf.slice(0, i);
          buf = buf.slice(i + 2);
          if (block.trim()) forward(block.replace(/\r/g, ''));
        }
      }
      if (buf.trim()) forward(buf.replace(/\r/g, ''));
      let delivery = null;
      if (status === 'ok' && outText.trim() && req.body && req.body.deliver) {
        const last = [...parsed.messages].reverse().find((m) => m.role === 'user');
        delivery = await deliverResult(userId, req.body, outText, typeof last?.content === 'string' ? last.content.slice(0, 500) : '');
        if (!apiMode && delivery) send(`data: ${JSON.stringify({ type: 'delivery', ...delivery })}\n\n`);
      }
      if (apiMode) {
        if (status === 'error' || !outText.trim()) { status = 'error'; res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE)); }
        else res.json({ id: runId != null ? String(runId) : null, output: outText, usage: { input_tokens: inTok, output_tokens: outTok }, remaining_runs: Math.max(0, Math.max(0, ent.limit - ent.used) + (ent.extra || 0) - 1), ...(delivery ? { delivery } : {}) });
      } else res.end();
    } catch (e) {
      if (ac.signal.aborted) {
        status = 'aborted';
      } else {
        status = 'error';
        log.error('[run] stream failed:', e);
        if (!res.headersSent) {
          res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE));
        } else if (!res.writableEnded) {
          res.write(`event: error\ndata: ${JSON.stringify({ type: 'error', error: { type: 'unavailable', message: MSG_UNAVAILABLE } })}\n\n`);
          res.end();
        }
      }
    } finally {
      release();
      if (status === 'ok' && outText.trim()) {
        const last = [...parsed.messages].reverse().find((m) => m.role === 'user');
        const c = last && last.content;
        const q = (typeof c === 'string' ? c : Array.isArray(c) ? c.filter((b) => b && b.type === 'text').map((b) => b.text).join(' ') : '') || '(attachment)';
        store.addHistory(userId, q.slice(0, 2000), outText).catch((e) => log.error('[run] history save failed:', e));
      }
      if (runId != null) {
        store.finishRun(runId, { status, input_tokens: inTok, output_tokens: outTok, duration_ms: Date.now() - t0 })
          .catch((e) => log.error('[run] finishRun failed:', e));
      }
    }
  };
  app.post('/api/run', requireUser, runLimiter, express.json({ limit: '25mb' }), runHandler);
  // Public integration endpoint: Authorization: Bearer nxk_… → full result as JSON.
  app.post('/api/v1/run', apiKeyAuth, runLimiter, express.json({ limit: '2mb' }), (req, res) => {
    const b = req.body || {};
    if (typeof b.prompt === 'string' && !b.messages) req.body = { ...b, messages: [{ role: 'user', content: b.prompt }] };
    req.apiMode = true;
    return runHandler(req, res);
  });

  // ── Frontend ──────────────────────────────────────────────
  app.use('/api', (_req, res) => res.status(404).json(errBody('not_found', 'Not found.')));
  app.use(
    express.static(path.join(__dirname, '..', 'public'), {
      index: 'index.html',
      extensions: ['html'], // /admin → admin.html
      setHeaders(res, file) {
        if (file.endsWith('.html')) res.setHeader('Cache-Control', 'no-cache');
      },
    })
  );

  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    if (err && err.type === 'entity.too.large') {
      return res.status(413).json(errBody('too_large', 'That upload is too large. Try smaller or fewer attachments.'));
    }
    if (err && err.type === 'entity.parse.failed') {
      return res.status(400).json(errBody('invalid_request', 'Malformed request.'));
    }
    log.error('[server] unhandled:', err);
    res.status(500).json(errBody('server_error', MSG_UNAVAILABLE));
  });

  return app;
}
