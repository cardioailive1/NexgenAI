// Admin API. Mounted behind requireUser + requireRole('admin'). Every change is audit-logged.
import express from 'express';
import { errBody, MSG_UNAVAILABLE } from './http.js';
import { monthStartIso, isActive } from './billing.js';
import * as sec from './security.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DAY = 86_400_000;

export function createAdminRouter({ cfg, store, mailer, log = console }) {
  const router = express.Router();

  const fail = (res, e, where) => {
    log.error(`[admin] ${where} failed:`, e);
    return res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE));
  };

  const view = (u, sub, runs = 0) => ({
    id: u.id, email: u.email, name: u.name, role: u.role, status: u.status,
    emailVerified: u.email_verified, mfaEnabled: u.totp_enabled,
    createdAt: u.created_at, lastLoginAt: u.last_login_at,
    subscription: sub ? {
      plan: sub.plan, status: sub.status, source: sub.source || sub.sub_source,
      currentPeriodEnd: sub.current_period_end, active: isActive(sub),
    } : null,
    runsThisMonth: runs,
  });

  // Load :id into req.target
  router.param('id', async (req, res, next, id) => {
    if (!UUID.test(id)) return res.status(404).json(errBody('not_found', 'User not found.'));
    try {
      req.target = await store.getUserById(id);
    } catch (e) { return fail(res, e, 'load user'); }
    if (!req.target) return res.status(404).json(errBody('not_found', 'User not found.'));
    next();
  });

  const audit = (req, action, meta) =>
    store.addAudit({ actorId: req.user.id, action, targetId: req.target ? req.target.id : null, meta })
      .catch((e) => log.error('[admin] audit write failed:', e));

  const notSelf = (req, res) => {
    if (req.target.id === req.user.id) {
      res.status(409).json(errBody('self', 'You can’t change your own role or status. Ask another admin.'));
      return false;
    }
    return true;
  };

  router.get('/stats', async (_req, res) => {
    try { res.json(await store.stats(monthStartIso())); } catch (e) { fail(res, e, 'stats'); }
  });

  router.get('/users', async (req, res) => {
    const search = typeof req.query.search === 'string' ? req.query.search.trim().slice(0, 100) : '';
    const pageSize = Math.min(100, Math.max(1, parseInt(req.query.pageSize, 10) || 25));
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    try {
      const [rows, total] = await Promise.all([
        store.listUsers({ search, limit: pageSize, offset: (page - 1) * pageSize }),
        store.countUsers(search),
      ]);
      const counts = await store.runCounts(rows.map((r) => r.id), monthStartIso());
      res.json({
        total, page, pageSize,
        users: rows.map((r) => view(r, r.plan ? {
          plan: r.plan, status: r.sub_status, source: r.sub_source, current_period_end: r.current_period_end,
        } : null, counts[r.id] || 0)),
      });
    } catch (e) { fail(res, e, 'list users'); }
  });

  router.get('/users/:id', async (req, res) => {
    try {
      const [sub, used] = await Promise.all([store.getSubscription(req.target.id), store.countRunsSince(req.target.id, monthStartIso())]);
      res.json(view(req.target, sub, used));
    } catch (e) { fail(res, e, 'get user'); }
  });

  router.patch('/users/:id', async (req, res) => {
    const { role, status } = req.body || {};
    const patch = {};
    if (role !== undefined) {
      if (role !== 'user' && role !== 'admin') return res.status(400).json(errBody('invalid', 'Role must be "user" or "admin".'));
      patch.role = role;
    }
    if (status !== undefined) {
      if (status !== 'active' && status !== 'suspended') return res.status(400).json(errBody('invalid', 'Status must be "active" or "suspended".'));
      patch.status = status;
    }
    if (!Object.keys(patch).length) return res.status(400).json(errBody('invalid', 'Nothing to change.'));
    if (!notSelf(req, res)) return;
    if (patch.role === 'user' && cfg.adminEmails.has(req.target.email)) {
      return res.status(409).json(errBody('env_admin', 'This user is listed in ADMIN_EMAILS. Remove them there to revoke admin access.'));
    }
    try {
      const updated = await store.updateUser(req.target.id, patch);
      if (patch.status === 'suspended') await store.deleteUserSessions(req.target.id); // lock out immediately
      await audit(req, 'user.update', { from: { role: req.target.role, status: req.target.status }, to: patch });
      res.json(view(updated, await store.getSubscription(updated.id)));
    } catch (e) { fail(res, e, 'update user'); }
  });

  router.post('/users/:id/subscription', async (req, res) => {
    const { plan, status = 'active' } = req.body || {};
    const days = Number.isFinite(+req.body?.days) ? Math.round(+req.body.days) : 30;
    if (!cfg.plans[plan]) return res.status(400).json(errBody('invalid', 'Choose a valid plan.'));
    if (status !== 'active' && status !== 'canceled') return res.status(400).json(errBody('invalid', 'Status must be "active" or "canceled".'));
    if (days < 1 || days > 3650) return res.status(400).json(errBody('invalid', 'Days must be between 1 and 3650.'));
    try {
      const prev = await store.getSubscription(req.target.id);
      const end = status === 'active' ? new Date(Date.now() + days * DAY) : new Date();
      await store.upsertSubscription({
        user_id: req.target.id, plan, status, source: 'admin',
        stripe_customer_id: prev ? prev.stripe_customer_id : null,
        stripe_subscription_id: prev ? prev.stripe_subscription_id : null,
        current_period_end: end.toISOString(),
      });
      await audit(req, 'subscription.set', { plan, status, days: status === 'active' ? days : null, previous: prev ? { plan: prev.plan, status: prev.status } : null });
      const sub = await store.getSubscription(req.target.id);
      res.json({
        ...view(req.target, sub, await store.countRunsSince(req.target.id, monthStartIso())),
        note: prev && prev.stripe_subscription_id && status === 'canceled'
          ? 'Access removed here. If this customer has a live Stripe subscription, cancel it in Stripe to stop billing.' : undefined,
      });
    } catch (e) { fail(res, e, 'set subscription'); }
  });

  router.post('/users/:id/reset-mfa', async (req, res) => {
    try {
      await store.updateUser(req.target.id, { totp_enabled: false, totp_secret: null, totp_last_step: null });
      await store.clearRecoveryCodes(req.target.id);
      await audit(req, 'user.reset_mfa');
      res.json({ ok: true });
    } catch (e) { fail(res, e, 'reset mfa'); }
  });

  router.post('/users/:id/revoke-sessions', async (req, res) => {
    try {
      await store.deleteUserSessions(req.target.id);
      await audit(req, 'user.revoke_sessions');
      res.json({ ok: true });
    } catch (e) { fail(res, e, 'revoke sessions'); }
  });

  router.post('/users/:id/send-reset', async (req, res) => {
    if (!mailer.enabled) return res.status(409).json(errBody('no_email', 'Email isn’t configured on this server.'));
    try {
      const token = sec.randomToken();
      await store.createAuthToken({ userId: req.target.id, type: 'reset', tokenHash: sec.sha256(token), expiresAt: new Date(Date.now() + 3600_000).toISOString() });
      await mailer.sendPasswordReset(req.target.email, req.target.name, token);
      await audit(req, 'user.send_reset');
      res.json({ ok: true });
    } catch (e) { fail(res, e, 'send reset'); }
  });

  router.get('/metrics', async (_req, res) => {
    try { res.json(await store.runMetrics(14)); } catch (e) { fail(res, e, 'metrics'); }
  });
  router.get('/scoping', async (_req, res) => {
    try { res.json({ requests: await store.listScoping(200) }); } catch (e) { fail(res, e, 'scoping list'); }
  });
  router.post('/scoping/:sid', async (req, res) => {
    const status = req.body && req.body.status;
    if (!/^\d{1,12}$/.test(req.params.sid) || !['new', 'contacted', 'closed'].includes(status)) {
      return res.status(400).json(errBody('bad_request', 'Invalid request.'));
    }
    try {
      if (!(await store.setScopingStatus(req.params.sid, status))) return res.status(404).json(errBody('not_found', 'Not found.'));
      await store.addAudit({ actorId: req.user.id, action: 'scoping.status', targetId: null, meta: { id: req.params.sid, status } })
        .catch((e) => log.error('[admin] audit write failed:', e));
      res.json({ ok: true });
    } catch (e) { fail(res, e, 'scoping update'); }
  });

  router.get('/audit', async (req, res) => {
    const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 50));
    try { res.json({ entries: await store.listAudit(limit) }); } catch (e) { fail(res, e, 'audit'); }
  });

  return router;
}
