// Authentication: sessions, signup/login, MFA, email verification, password reset.
import express from 'express';
import crypto from 'node:crypto';
import rateLimit from 'express-rate-limit';
import QRCode from 'qrcode';
import * as sec from './security.js';
import { publicUser } from './store.js';
import { errBody, MSG_UNAVAILABLE, SUPPORT } from './http.js';

export const COOKIE = 'na_session';
const MAX_FAILS = 8;
const LOCK_MS = 15 * 60 * 1000;
const DAY = 86_400_000;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

const normEmail = (e) => (typeof e === 'string' ? e.trim().toLowerCase() : '');
const cleanName = (n) => (typeof n === 'string' ? n.replace(/[\u0000-\u001f\u007f]/g, '').trim() : '');
const isStr = (v) => typeof v === 'string';

export function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch { /* ignore */ }
    }
  }
  return out;
}

/** Reject cross-site state-changing requests (defence in depth on top of SameSite=Lax cookies). */
export function csrfGuard(cfg) {
  const allowedHost = cfg.appUrl ? new URL(cfg.appUrl).host : null;
  const deny = (res) => res.status(403).json(errBody('forbidden_origin', 'Request blocked.'));
  return (req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
    const origin = req.headers.origin;
    if (origin) {
      let host;
      try { host = new URL(origin).host; } catch { return deny(res); }
      return host === req.get('host') || host === allowedHost ? next() : deny(res);
    }
    const site = req.headers['sec-fetch-site'];
    if (site && site !== 'same-origin' && site !== 'none') return deny(res);
    next();
  };
}

export function makeRequireUser({ store, log = console }) {
  return async function requireUser(req, res, next) {
    const token = parseCookies(req.headers.cookie)[COOKIE];
    if (!token) return res.status(401).json(errBody('unauthorized', 'Please sign in to continue.'));
    const hash = sec.sha256(token);
    let user;
    try {
      user = await store.getSessionUser(hash);
    } catch (e) {
      log.error('[auth] session lookup failed:', e);
      return res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE));
    }
    if (!user) return res.status(401).json(errBody('unauthorized', 'Your session has expired. Please sign in again.'));
    if (user.status !== 'active') {
      return res.status(403).json(errBody('suspended', `This account has been suspended. Contact ${SUPPORT}.`));
    }
    req.user = user;
    req.sessionHash = hash;
    next();
  };
}

export const requireRole = (role) => (req, res, next) =>
  req.user && req.user.role === role
    ? next()
    : res.status(403).json(errBody('forbidden', 'You don’t have access to this.'));

export const createAdminGuard = () => requireRole('admin');

export function createAuthRouter({ cfg, store, mailer, log = console }) {
  const router = express.Router();
  const requireUser = makeRequireUser({ store, log });

  const limiter = (windowMs, limit, message) => rateLimit({
    windowMs, limit: limit * cfg.rateLimitScale, standardHeaders: true, legacyHeaders: false,
    handler: (_req, res) => res.status(429).json(errBody('rate_limited', message || 'Too many attempts. Please wait a few minutes and try again.')),
  });
  const loginLimit = limiter(15 * 60_000, 30);
  const signupLimit = limiter(60 * 60_000, 10);
  const emailLimit = limiter(60 * 60_000, 8);

  const unavailable = (res, e, where) => {
    log.error(`[auth] ${where} failed:`, e);
    return res.status(503).json(errBody('unavailable', MSG_UNAVAILABLE));
  };

  async function promoteIfListed(user) {
    // Only trust ADMIN_EMAILS when ownership of the mailbox was actually proven by email.
    if (cfg.emailEnabled && user.email_verified && user.role !== 'admin' && cfg.adminEmails.has(user.email)) {
      return (await store.updateUser(user.id, { role: 'admin' })) || user;
    }
    return user;
  }

  async function startSession(req, res, user) {
    const token = sec.randomToken();
    await store.createSession({
      tokenHash: sec.sha256(token), userId: user.id,
      expiresAt: new Date(Date.now() + cfg.sessionDays * DAY).toISOString(),
      ip: req.ip, userAgent: req.get('user-agent'),
    });
    res.cookie(COOKIE, token, {
      httpOnly: true, secure: cfg.nodeEnv === 'production', sameSite: 'lax', path: '/', maxAge: cfg.sessionDays * DAY,
    });
    return store.updateUser(user.id, { last_login_at: new Date().toISOString(), failed_logins: 0, locked_until: null });
  }

  async function sendToken(user, type) {
    const token = sec.randomToken();
    const ttl = type === 'verify' ? 24 * 3600_000 : 3600_000;
    await store.createAuthToken({ userId: user.id, type, tokenHash: sec.sha256(token), expiresAt: new Date(Date.now() + ttl).toISOString() });
    if (type === 'verify') await mailer.sendVerification(user.email, user.name, token);
    else await mailer.sendPasswordReset(user.email, user.name, token);
  }

  /** TOTP code or single-use recovery code. */
  async function checkSecondFactor(user, input) {
    const code = String(input || '').trim();
    if (/^\d{6}$/.test(code)) {
      const step = sec.checkTotp(sec.decrypt(user.totp_secret, cfg.appSecret), code, user.totp_last_step);
      if (step == null) return false;
      await store.updateUser(user.id, { totp_last_step: step });
      return true;
    }
    if (/^[0-9a-f]{5}-[0-9a-f]{5}$/i.test(code)) {
      return store.useRecoveryCode(user.id, sec.sha256(sec.normalizeRecovery(code)));
    }
    return false;
  }

  const isLocked = (u) => u.locked_until && new Date(u.locked_until).getTime() > Date.now();
  const LOCKED_MSG = 'Too many failed attempts. Please try again in 15 minutes.';

  // ── Public config for the UI ───────────────────────────────
  router.get('/config', (_req, res) => res.json({
    emailEnabled: mailer.enabled,
    env: cfg.appEnv,
    paymentLinks: cfg.paymentLinks,
    // true only once a real run has gone through with web search switched on
    webSearch: !!(cfg.nexgenWebSearch && cfg.webSearchState && cfg.webSearchState.ok && !cfg.webSearchState.off),
  }));

  // ── Sign up ────────────────────────────────────────────────
  router.post('/signup', signupLimit, async (req, res) => {
    const { name, email, password } = req.body || {};
    const e = normEmail(email); const nm = cleanName(name);
    if (!nm || nm.length > 80) return res.status(400).json(errBody('invalid', 'Enter your full name.'));
    if (!EMAIL_RE.test(e) || e.length > 254) return res.status(400).json(errBody('invalid', 'Enter a valid email address.'));
    const problem = sec.passwordProblem(password, e);
    if (problem) return res.status(400).json(errBody('weak_password', problem));

    try {
      const existing = await store.getUserByEmail(e);
      if (existing) {
        if (!mailer.enabled) return res.status(409).json(errBody('exists', 'An account with this email already exists. Please sign in.'));
        if (!existing.email_verified) await sendToken(existing, 'verify').catch((err) => log.error('[auth] verify email failed:', err));
        return res.status(202).json({ ok: true, needsVerification: true });
      }

      const passwordHash = await sec.hashPassword(password);
      let user;
      try {
        user = await store.createUser({
          id: crypto.randomUUID(), email: e, name: nm, passwordHash,
          emailVerified: !mailer.enabled, // without email we can't prove ownership
        });
      } catch (err) {
        if (err.code === '23505') return res.status(202).json({ ok: true, needsVerification: mailer.enabled });
        throw err;
      }

      if (mailer.enabled) {
        await sendToken(user, 'verify').catch((err) => log.error('[auth] verify email failed:', err));
        return res.status(202).json({ ok: true, needsVerification: true });
      }
      user = await startSession(req, res, user);
      return res.status(201).json({ ok: true, needsVerification: false, user: publicUser(user) });
    } catch (err) { return unavailable(res, err, 'signup'); }
  });

  router.post('/verify-email', loginLimit, async (req, res) => {
    const { token } = req.body || {};
    if (!isStr(token) || token.length > 200) return res.status(400).json(errBody('invalid', 'This verification link is invalid or has expired.'));
    try {
      const userId = await store.consumeAuthToken('verify', sec.sha256(token));
      if (!userId) return res.status(400).json(errBody('invalid', 'This verification link is invalid or has expired.'));
      const user = await store.updateUser(userId, { email_verified: true });
      if (user) await promoteIfListed(user);
      return res.json({ ok: true });
    } catch (err) { return unavailable(res, err, 'verify-email'); }
  });

  router.post('/resend-verification', emailLimit, async (req, res) => {
    try {
      const user = mailer.enabled ? await store.getUserByEmail(normEmail((req.body || {}).email)) : null;
      if (user && !user.email_verified) await sendToken(user, 'verify').catch((err) => log.error('[auth] resend failed:', err));
    } catch (err) { log.error('[auth] resend-verification failed:', err); }
    res.json({ ok: true }); // identical response whether or not the account exists
  });

  // ── Log in ─────────────────────────────────────────────────
  router.post('/login', loginLimit, async (req, res) => {
    const { email, password } = req.body || {};
    const e = normEmail(email);
    if (!EMAIL_RE.test(e) || !isStr(password) || !password || password.length > 128) {
      return res.status(401).json(errBody('invalid_credentials', 'Incorrect email or password.'));
    }
    try {
      let user = await store.getUserByEmail(e);
      if (!user) { await sec.fakeVerify(password); return res.status(401).json(errBody('invalid_credentials', 'Incorrect email or password.')); }
      if (isLocked(user)) return res.status(429).json(errBody('locked', LOCKED_MSG));

      if (!(await sec.verifyPassword(password, user.password_hash))) {
        const r = await store.recordFailedLogin(user.id, MAX_FAILS, LOCK_MS);
        return res.status(r.locked ? 429 : 401).json(r.locked
          ? errBody('locked', LOCKED_MSG) : errBody('invalid_credentials', 'Incorrect email or password.'));
      }
      if (user.status !== 'active') return res.status(403).json(errBody('suspended', `This account has been suspended. Contact ${SUPPORT}.`));
      if (!user.email_verified) return res.status(403).json(errBody('email_not_verified', 'Please verify your email first. Check your inbox for the link.'));

      user = await promoteIfListed(user);
      if (user.totp_enabled) {
        const mfaToken = sec.signToken({ uid: user.id, purpose: 'mfa' }, cfg.appSecret, 300);
        return res.json({ mfaRequired: true, mfaToken });
      }
      user = await startSession(req, res, user);
      return res.json({ user: publicUser(user) });
    } catch (err) { return unavailable(res, err, 'login'); }
  });

  router.post('/login/mfa', loginLimit, async (req, res) => {
    const { mfaToken, code } = req.body || {};
    const data = sec.verifyToken(mfaToken, cfg.appSecret);
    if (!data || data.purpose !== 'mfa') return res.status(401).json(errBody('expired', 'Your sign-in expired. Please start again.'));
    try {
      let user = await store.getUserById(data.uid);
      if (!user || user.status !== 'active' || !user.totp_enabled) return res.status(401).json(errBody('expired', 'Your sign-in expired. Please start again.'));
      if (isLocked(user)) return res.status(429).json(errBody('locked', LOCKED_MSG));
      if (!(await checkSecondFactor(user, code))) {
        const r = await store.recordFailedLogin(user.id, MAX_FAILS, LOCK_MS);
        return res.status(r.locked ? 429 : 401).json(r.locked
          ? errBody('locked', LOCKED_MSG) : errBody('invalid_code', 'Incorrect code. Try again.'));
      }
      user = await startSession(req, res, user);
      return res.json({ user: publicUser(user) });
    } catch (err) { return unavailable(res, err, 'login/mfa'); }
  });

  // ── Log out ────────────────────────────────────────────────
  router.post('/logout', async (req, res) => {
    const token = parseCookies(req.headers.cookie)[COOKIE];
    try { if (token) await store.deleteSession(sec.sha256(token)); } catch (err) { log.error('[auth] logout failed:', err); }
    res.clearCookie(COOKIE, { path: '/' });
    res.json({ ok: true });
  });

  router.post('/logout-all', requireUser, async (req, res) => {
    try { await store.deleteUserSessions(req.user.id); } catch (err) { return unavailable(res, err, 'logout-all'); }
    res.clearCookie(COOKIE, { path: '/' });
    res.json({ ok: true });
  });

  // ── Forgot / reset password ────────────────────────────────
  router.post('/forgot', emailLimit, async (req, res) => {
    try {
      const user = mailer.enabled ? await store.getUserByEmail(normEmail((req.body || {}).email)) : null;
      if (user && user.status === 'active') await sendToken(user, 'reset').catch((err) => log.error('[auth] reset email failed:', err));
    } catch (err) { log.error('[auth] forgot failed:', err); }
    res.json({ ok: true }); // never reveal whether the email is registered
  });

  router.post('/reset', loginLimit, async (req, res) => {
    const { token, password } = req.body || {};
    if (!isStr(token) || token.length > 200) return res.status(400).json(errBody('invalid', 'This reset link is invalid or has expired.'));
    try {
      const pending = await store.consumeAuthToken('reset', sec.sha256(token));
      if (!pending) return res.status(400).json(errBody('invalid', 'This reset link is invalid or has expired.'));
      const user = await store.getUserById(pending);
      const problem = sec.passwordProblem(password, user ? user.email : '');
      if (problem) {
        // Don't burn the link on a rejected password.
        await sendToken(user, 'reset').catch(() => {});
        return res.status(400).json(errBody('weak_password', problem + ' We’ve sent you a fresh reset link.'));
      }
      await store.updateUser(user.id, {
        password_hash: await sec.hashPassword(password), email_verified: true, failed_logins: 0, locked_until: null,
      });
      await store.deleteUserSessions(user.id); // sign out everywhere
      return res.json({ ok: true });
    } catch (err) { return unavailable(res, err, 'reset'); }
  });

  // ── Account: change password ───────────────────────────────
  router.post('/change-password', requireUser, loginLimit, async (req, res) => {
    const { currentPassword, newPassword } = req.body || {};
    try {
      if (!isStr(currentPassword) || !(await sec.verifyPassword(currentPassword, req.user.password_hash))) {
        return res.status(400).json(errBody('invalid_credentials', 'Your current password is incorrect.'));
      }
      const problem = sec.passwordProblem(newPassword, req.user.email);
      if (problem) return res.status(400).json(errBody('weak_password', problem));
      await store.updateUser(req.user.id, { password_hash: await sec.hashPassword(newPassword) });
      await store.deleteUserSessions(req.user.id, req.sessionHash);
      return res.json({ ok: true });
    } catch (err) { return unavailable(res, err, 'change-password'); }
  });

  // ── Account: MFA (TOTP + recovery codes) ───────────────────
  router.post('/mfa/setup', requireUser, async (req, res) => {
    if (req.user.totp_enabled) return res.status(409).json(errBody('already_enabled', 'Two-factor authentication is already on.'));
    try {
      const secret = sec.newTotpSecret();
      await store.updateUser(req.user.id, { totp_secret: sec.encrypt(secret, cfg.appSecret), totp_enabled: false, totp_last_step: null });
      const otpauthUrl = sec.totpUri(secret, req.user.email);
      const qr = await QRCode.toDataURL(otpauthUrl, { margin: 1, width: 240 });
      return res.json({ secret, otpauthUrl, qr });
    } catch (err) { return unavailable(res, err, 'mfa/setup'); }
  });

  router.post('/mfa/enable', requireUser, loginLimit, async (req, res) => {
    if (req.user.totp_enabled) return res.status(409).json(errBody('already_enabled', 'Two-factor authentication is already on.'));
    if (!req.user.totp_secret) return res.status(400).json(errBody('invalid', 'Start setup first.'));
    try {
      const step = sec.checkTotp(sec.decrypt(req.user.totp_secret, cfg.appSecret), (req.body || {}).code, null);
      if (step == null) return res.status(400).json(errBody('invalid_code', 'Incorrect code. Check your authenticator app and try again.'));
      await store.updateUser(req.user.id, { totp_enabled: true, totp_last_step: step });
      const codes = sec.newRecoveryCodes();
      await store.replaceRecoveryCodes(req.user.id, codes.map((c) => sec.sha256(sec.normalizeRecovery(c))));
      return res.json({ ok: true, recoveryCodes: codes });
    } catch (err) { return unavailable(res, err, 'mfa/enable'); }
  });

  router.post('/mfa/disable', requireUser, loginLimit, async (req, res) => {
    const { password, code } = req.body || {};
    if (!req.user.totp_enabled) return res.status(409).json(errBody('not_enabled', 'Two-factor authentication is not on.'));
    try {
      if (!isStr(password) || !(await sec.verifyPassword(password, req.user.password_hash))) {
        return res.status(400).json(errBody('invalid_credentials', 'Your password is incorrect.'));
      }
      if (!(await checkSecondFactor(req.user, code))) return res.status(400).json(errBody('invalid_code', 'Incorrect code.'));
      await store.updateUser(req.user.id, { totp_enabled: false, totp_secret: null, totp_last_step: null });
      await store.clearRecoveryCodes(req.user.id);
      return res.json({ ok: true });
    } catch (err) { return unavailable(res, err, 'mfa/disable'); }
  });

  return router;
}
