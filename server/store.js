// PostgreSQL data access. Every query is parameterised.

const USER_PATCH_COLUMNS = new Set([
  'name', 'password_hash', 'role', 'status', 'email_verified', 'totp_secret', 'totp_enabled',
  'totp_last_step', 'failed_logins', 'locked_until', 'last_login_at',
]);

export function createStore(pool) {
  const q = (text, params) => pool.query(text, params);
  const one = async (text, params) => (await q(text, params)).rows[0] || null;
  const n = (v) => Number(v || 0);

  return {
    // ── Users ────────────────────────────────────────────────
    async createUser({ id, email, name, passwordHash, role = 'user', emailVerified = false }) {
      return one(
        `insert into users (id, email, name, password_hash, role, email_verified)
         values ($1, $2, $3, $4, $5, $6) returning *`,
        [id, email, name, passwordHash, role, emailVerified]
      );
    },

    ping: () => q('select 1'),
    getUserByEmail: (email) => one('select * from users where email = $1', [email]),
    getUserById: (id) => one('select * from users where id = $1', [id]),

    async updateUser(id, patch) {
      const keys = Object.keys(patch).filter((k) => USER_PATCH_COLUMNS.has(k));
      if (!keys.length) return this.getUserById(id);
      const sets = keys.map((k, i) => `${k} = $${i + 2}`).join(', ');
      return one(`update users set ${sets} where id = $1 returning *`, [id, ...keys.map((k) => patch[k])]);
    },

    /** Atomically count a failed attempt; lock the account when the limit is reached. */
    async recordFailedLogin(id, maxFails, lockMs) {
      const row = await one('update users set failed_logins = failed_logins + 1 where id = $1 returning failed_logins', [id]);
      if (row && row.failed_logins >= maxFails) {
        await q('update users set failed_logins = 0, locked_until = $2 where id = $1', [id, new Date(Date.now() + lockMs).toISOString()]);
        return { locked: true };
      }
      return { locked: false };
    },

    async listUsers({ search, limit, offset }) {
      const params = []; let where = '';
      if (search) { params.push(`%${search}%`); where = `where u.email ilike $1 or u.name ilike $1`; }
      params.push(limit, offset);
      const { rows } = await q(
        `select u.id, u.email, u.name, u.role, u.status, u.email_verified, u.totp_enabled, u.created_at, u.last_login_at,
                s.plan, s.status as sub_status, s.source as sub_source, s.current_period_end
           from users u left join subscriptions s on s.user_id = u.id
           ${where} order by u.created_at desc limit $${params.length - 1} offset $${params.length}`,
        params
      );
      return rows;
    },

    async countUsers(search) {
      const r = search
        ? await one('select count(*) as n from users where email ilike $1 or name ilike $1', [`%${search}%`])
        : await one('select count(*) as n from users');
      return n(r.n);
    },

    /** { [userId]: runs } for the given users since `sinceIso`. */
    async runCounts(userIds, sinceIso) {
      if (!userIds.length) return {};
      const ph = userIds.map((_, i) => `$${i + 2}`).join(', ');
      const { rows } = await q(
        `select user_id, count(*) as n from runs where created_at >= $1 and user_id in (${ph}) group by user_id`,
        [sinceIso, ...userIds]
      );
      return Object.fromEntries(rows.map((r) => [r.user_id, n(r.n)]));
    },

    async stats(sinceIso) {
      const users = await one('select count(*) as n from users');
      const admins = await one(`select count(*) as n from users where role = 'admin'`);
      const suspended = await one(`select count(*) as n from users where status = 'suspended'`);
      const runs = await one('select count(*) as n from runs where created_at >= $1', [sinceIso]);
      const plans = await q(`select plan, count(*) as n from subscriptions where status = 'active' group by plan`);
      return {
        users: n(users.n), admins: n(admins.n), suspended: n(suspended.n), runsThisMonth: n(runs.n),
        activePlans: Object.fromEntries(plans.rows.map((r) => [r.plan, n(r.n)])),
      };
    },

    // ── Sessions ─────────────────────────────────────────────
    async createSession({ tokenHash, userId, expiresAt, ip, userAgent }) {
      await q(
        'insert into sessions (token_hash, user_id, expires_at, ip, user_agent) values ($1, $2, $3, $4, $5)',
        [tokenHash, userId, expiresAt, ip || null, (userAgent || '').slice(0, 300)]
      );
    },

    /** The user behind a live session, or null. */
    getSessionUser: (tokenHash) => one(
      `select u.* from sessions s join users u on u.id = s.user_id
        where s.token_hash = $1 and s.expires_at > now()`,
      [tokenHash]
    ),

    deleteSession: (tokenHash) => q('delete from sessions where token_hash = $1', [tokenHash]),

    async deleteUserSessions(userId, exceptHash = null) {
      if (exceptHash) await q('delete from sessions where user_id = $1 and token_hash <> $2', [userId, exceptHash]);
      else await q('delete from sessions where user_id = $1', [userId]);
    },

    async purgeExpired() {
      await q('delete from sessions where expires_at < now()');
      await q(`delete from auth_tokens where expires_at < $1`, [new Date(Date.now() - 86400e3).toISOString()]);
    },

    // ── One-time email tokens ────────────────────────────────
    async createAuthToken({ userId, type, tokenHash, expiresAt }) {
      await q('delete from auth_tokens where user_id = $1 and type = $2', [userId, type]);
      await q('insert into auth_tokens (token_hash, user_id, type, expires_at) values ($1, $2, $3, $4)', [tokenHash, userId, type, expiresAt]);
    },

    /** Marks the token used and returns its user id, or null if invalid/expired/used. */
    async consumeAuthToken(type, tokenHash) {
      const r = await one(
        `update auth_tokens set used_at = now()
          where type = $1 and token_hash = $2 and used_at is null and expires_at > now()
          returning user_id`,
        [type, tokenHash]
      );
      return r ? r.user_id : null;
    },

    // ── MFA recovery codes ───────────────────────────────────
    async replaceRecoveryCodes(userId, hashes) {
      await q('delete from recovery_codes where user_id = $1', [userId]);
      for (const h of hashes) await q('insert into recovery_codes (user_id, code_hash) values ($1, $2)', [userId, h]);
    },

    async useRecoveryCode(userId, codeHash) {
      const r = await one(
        'update recovery_codes set used_at = now() where user_id = $1 and code_hash = $2 and used_at is null returning id',
        [userId, codeHash]
      );
      return !!r;
    },

    clearRecoveryCodes: (userId) => q('delete from recovery_codes where user_id = $1', [userId]),

    // ── Subscriptions / usage ────────────────────────────────
    getSubscription: (userId) => one('select * from subscriptions where user_id = $1', [userId]),
    findSubscriptionByCustomer: (customerId) => one('select * from subscriptions where stripe_customer_id = $1', [customerId]),

    async upsertSubscription(row) {
      await q(
        `insert into subscriptions (user_id, plan, status, source, stripe_customer_id, stripe_subscription_id, current_period_end)
         values ($1, $2, $3, $4, $5, $6, $7)
         on conflict (user_id) do update set
           plan = excluded.plan, status = excluded.status, source = excluded.source,
           stripe_customer_id = excluded.stripe_customer_id,
           stripe_subscription_id = excluded.stripe_subscription_id,
           current_period_end = excluded.current_period_end, updated_at = now()`,
        [row.user_id, row.plan, row.status, row.source || 'stripe', row.stripe_customer_id || null,
         row.stripe_subscription_id || null, row.current_period_end || null]
      );
    },

    async countRunsSince(userId, sinceIso) {
      const r = await one('select count(*) as n from runs where user_id = $1 and created_at >= $2 and status <> \'error\'', [userId, sinceIso]);
      return n(r.n);
    },

    // ── Extra-run packs ──
    async addRunPack(userId, runs, ref) {
      const { rows } = await pool.query('insert into run_packs (user_id, runs, ref) values ($1,$2,$3) on conflict (ref) do nothing returning id', [userId, runs, ref || null]);
      return rows.length > 0;
    },
    /** Purchased runs not yet used. Pack runs that failed are not counted as used. */
    async packBalance(userId) {
      const bought = await one('select coalesce(sum(runs),0) as n from run_packs where user_id = $1', [userId]);
      const used = await one("select count(*) as n from runs where user_id = $1 and from_pack and status <> 'error'", [userId]);
      return Math.max(0, n(bought.n) - n(used.n));
    },

    async createRun(userId, model, source = 'web', fromPack = false) {
      const r = await one('insert into runs (user_id, model, source, from_pack) values ($1, $2, $3, $4) returning id', [userId, model, source, !!fromPack]);
      return r.id;
    },

    finishRun: (runId, p) => q(
      'update runs set status = $2, input_tokens = $3, output_tokens = $4, duration_ms = $5 where id = $1',
      [runId, p.status, p.input_tokens ?? null, p.output_tokens ?? null, p.duration_ms ?? null]
    ),

    // ── Observability: aggregate run health for the admin Monitoring tab ──
    async runMetrics(days = 14) {
      const since = new Date(Date.now() - days * 86400_000).toISOString();
      const { rows } = await pool.query(
        'select id, user_id, status, source, input_tokens, output_tokens, duration_ms, created_at from runs where created_at >= $1 order by id desc', [since]);
      const dayKey = (d) => new Date(d).toISOString().slice(0, 10);
      const byDay = new Map();
      for (let i = days - 1; i >= 0; i--) byDay.set(dayKey(Date.now() - i * 86400_000), { day: null, runs: 0, errors: 0 });
      const dur = [];
      const t = { runs: rows.length, ok: 0, error: 0, aborted: 0, api: 0, input_tokens: 0, output_tokens: 0 };
      for (const r of rows) {
        if (r.status === 'ok') t.ok++; else if (r.status === 'error') t.error++; else if (r.status === 'aborted') t.aborted++;
        if (r.source === 'api') t.api++;
        t.input_tokens += r.input_tokens || 0; t.output_tokens += r.output_tokens || 0;
        if (r.status === 'ok' && r.duration_ms != null) dur.push(r.duration_ms);
        const b = byDay.get(dayKey(r.created_at)); if (b) { b.runs++; if (r.status === 'error') b.errors++; }
      }
      dur.sort((a, b) => a - b);
      const pct = (p) => (dur.length ? dur[Math.min(dur.length - 1, Math.floor(p * dur.length))] : null);
      const finished = t.ok + t.error;
      return {
        days, ...t,
        errorRate: finished ? t.error / finished : 0,
        avgMs: dur.length ? Math.round(dur.reduce((a, b) => a + b, 0) / dur.length) : null,
        p50Ms: pct(0.5), p95Ms: pct(0.95),
        perDay: [...byDay].map(([day, v]) => ({ ...v, day })),
        recentFailures: rows.filter((r) => r.status === 'error').slice(0, 15)
          .map((r) => ({ id: String(r.id), source: r.source, duration_ms: r.duration_ms, created_at: r.created_at })),
      };
    },

    // ── Live connectors ──
    async createConnection(userId, kind, name, configEnc) {
      const r = await one('insert into connections (user_id, kind, name, config_enc) values ($1,$2,$3,$4) returning id', [userId, kind, name, configEnc]);
      return String(r.id);
    },
    async listConnections(userId) {
      const { rows } = await pool.query('select id, kind, name, created_at, last_used_at from connections where user_id = $1 order by id desc', [userId]);
      return rows.map((r) => ({ ...r, id: String(r.id) }));
    },
    async getConnection(userId, id) {
      const { rows } = await pool.query('select id, kind, name, config_enc from connections where id = $1 and user_id = $2', [id, userId]);
      if (rows[0]) q('update connections set last_used_at = now() where id = $1', [id]).catch(() => {});
      return rows[0] ? { ...rows[0], id: String(rows[0].id) } : null;
    },
    async deleteConnection(userId, id) {
      const { rows } = await pool.query('select id from connections where id = $1 and user_id = $2', [id, userId]);
      if (!rows[0]) return false;
      await q('delete from connections where id = $1', [id]);
      return true;
    },

    // ── Personal API keys (integrations) ──
    async createApiKey(userId, name, prefix, keyHash) {
      const r = await one('insert into api_keys (user_id, name, prefix, key_hash) values ($1,$2,$3,$4) returning id', [userId, name, prefix, keyHash]);
      return String(r.id);
    },
    async listApiKeys(userId) {
      const { rows } = await pool.query('select id, name, prefix, created_at, last_used_at from api_keys where user_id = $1 and revoked_at is null order by id desc', [userId]);
      return rows.map((r) => ({ ...r, id: String(r.id) }));
    },
    async revokeApiKey(userId, id) {
      const { rows } = await pool.query('select id from api_keys where id = $1 and user_id = $2 and revoked_at is null', [id, userId]);
      if (!rows[0]) return false;
      await q('update api_keys set revoked_at = now() where id = $1', [id]);
      return true;
    },
    async getUserByApiKeyHash(hash) {
      const { rows } = await pool.query('select id, user_id from api_keys where key_hash = $1 and revoked_at is null', [hash]);
      if (!rows[0]) return null;
      q('update api_keys set last_used_at = now() where id = $1', [rows[0].id]).catch(() => {});
      return this.getUserById(rows[0].user_id);
    },
    // ── Custom-build scoping requests ──
    async addScoping(r) {
      const row = await one('insert into scoping_requests (name, email, company, details) values ($1,$2,$3,$4) returning id',
        [r.name, r.email, r.company || null, r.details]);
      return String(row.id);
    },
    async listScoping(limit = 100) {
      const { rows } = await pool.query('select id, name, email, company, details, status, created_at from scoping_requests order by id desc');
      return rows.slice(0, limit).map((x) => ({ ...x, id: String(x.id) }));
    },
    async setScopingStatus(id, status) {
      const { rows } = await pool.query('select id from scoping_requests where id = $1', [id]);
      if (!rows[0]) return false;
      await q('update scoping_requests set status = $2 where id = $1', [id, status]);
      return true;
    },

    // ── Per-user run history (what the person asked and got back) ──
    async addHistory(userId, query, content, keep = 100) {
      await q('insert into run_history (user_id, query, content) values ($1, $2, $3)', [userId, query, content]);
      const { rows } = await pool.query('select id from run_history where user_id = $1 order by id desc', [userId]);
      const old = rows.slice(keep).map((r) => r.id);
      for (const id of old) await q('delete from run_history where id = $1', [id]);
    },
    async listHistory(userId, limit = 100) {
      const { rows } = await pool.query(
        'select id, query, content, created_at from run_history where user_id = $1 order by id desc', [userId]);
      return rows.slice(0, limit).map((r) => ({ id: String(r.id), query: r.query, snippet: r.content.slice(0, 140), created_at: r.created_at }));
    },
    async getHistory(userId, id) {
      const { rows } = await pool.query('select id, query, content, created_at from run_history where id = $1 and user_id = $2', [id, userId]);
      return rows[0] ? { id: String(rows[0].id), query: rows[0].query, content: rows[0].content, created_at: rows[0].created_at } : null;
    },
    async deleteHistory(userId, id) {
      const { rows } = await pool.query('select id from run_history where id = $1 and user_id = $2', [id, userId]);
      if (!rows[0]) return false;
      await q('delete from run_history where id = $1 and user_id = $2', [id, userId]);
      return true;
    },

    /** Idempotency for Stripe webhooks. Returns true if this event is new. */
    async claimStripeEvent(eventId, type) {
      try {
        await q('insert into stripe_events (id, type) values ($1, $2)', [eventId, type]);
        return true;
      } catch (e) {
        if (e.code === '23505') return false;
        throw e;
      }
    },
    releaseStripeEvent: (eventId) => q('delete from stripe_events where id = $1', [eventId]),

    // ── Audit log ────────────────────────────────────────────
    addAudit: ({ actorId, action, targetId = null, meta = null }) => q(
      'insert into audit_log (actor_id, action, target_id, meta) values ($1, $2, $3, $4)',
      [actorId, action, targetId, meta ? JSON.stringify(meta) : null]
    ),

    async listAudit(limit) {
      const { rows } = await q(
        `select a.id, a.action, a.meta, a.created_at, a.actor_id, a.target_id,
                ua.email as actor_email, ut.email as target_email
           from audit_log a left join users ua on ua.id = a.actor_id left join users ut on ut.id = a.target_id
          order by a.created_at desc, a.id desc limit $1`,
        [limit]
      );
      return rows.map((r) => ({ ...r, meta: r.meta ? JSON.parse(r.meta) : null }));
    },

    async ping() { await q('select 1'); return true; },
  };
}

/** What the browser may see about a user. */
export function publicUser(u) {
  return {
    id: u.id, email: u.email, name: u.name, role: u.role,
    emailVerified: u.email_verified, mfaEnabled: u.totp_enabled,
  };
}
