// Central configuration. Reads from environment, validates in production.

const num = (v, d) => {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : d;
};

export function loadConfig(env = process.env) {
  const cfg = {
    nodeEnv: env.NODE_ENV || 'development',
    port: num(env.PORT, 10000),
    appEnv: ['production', 'staging', 'development'].includes(env.APP_ENV) ? env.APP_ENV : (env.NODE_ENV === 'production' ? 'production' : 'development'),
    appUrl: (env.APP_URL || '').replace(/\/$/, ''),

    anthropicKey: env.ANTHROPIC_API_KEY || '',
    nexgenKey: env.NEXGEN_API_KEY || '',
    // Ask the NexGen service to search the web for Research (needs BRAVE_API_KEY and a paid plan on that service).
    nexgenWebSearch: /^(1|true|yes|on)$/i.test(env.NEXGEN_WEB_SEARCH || ''),
    webSearchState: { off: false, ok: false },   // runtime: learned from real responses
    nexgenBaseUrl: (env.NEXGEN_BASE_URL || '').replace(/\/$/, ''),
    anthropicBaseUrl: (env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com').replace(/\/$/, ''),
    model: env.ANTHROPIC_MODEL || 'claude-sonnet-4-6',
    maxOutputTokens: num(env.MAX_OUTPUT_TOKENS, 8000),

    databaseUrl: env.DATABASE_URL || '',
    databaseSsl: env.DATABASE_SSL === 'true',

    // Signs login challenges and encrypts MFA secrets. Changing it invalidates both.
    appSecret: env.APP_SECRET || '',

    resendApiKey: env.RESEND_API_KEY || '',
    emailFrom: env.EMAIL_FROM || '',
    // Verified accounts with these emails are always admins.
    adminEmails: new Set(
      (env.ADMIN_EMAILS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)
    ),

    // Payment wall: ON when Stripe is configured (override with REQUIRE_PAYMENT=true|false).
    paymentsRequired: env.REQUIRE_PAYMENT ? /^(1|true|yes|on)$/i.test(env.REQUIRE_PAYMENT) : !!env.STRIPE_SECRET_KEY,
    stripeSecretKey: env.STRIPE_SECRET_KEY || '',
    stripeWebhookSecret: env.STRIPE_WEBHOOK_SECRET || '',

    runsPerMinute: num(env.RUNS_PER_MINUTE, 6),
    maxConcurrentRuns: num(env.MAX_CONCURRENT_RUNS, 2),
    sessionDays: num(env.SESSION_DAYS, 14),
    // Multiplies the per-IP limits on login/signup/email endpoints (tests raise it).
    rateLimitScale: num(env.RATE_LIMIT_SCALE, 1),

    // Stripe Payment Links, one per plan. Must be created for the same price as the plan amount below.
    paymentLinks: { starter: env.PAYMENT_LINK_STARTER || '', pro: env.PAYMENT_LINK_PRO || '', enterprise: env.PAYMENT_LINK_ENTERPRISE || '', pack: env.PAYMENT_LINK_PACK || '' },
    // Extra runs, sold when a customer has used their monthly allowance. Balance carries over until used.
    pack: { amount: num(env.PACK_AMOUNT, 9900), runs: num(env.PACK_RUNS, 50) },
    plans: {
      starter:    { amount: num(env.PLAN_STARTER_AMOUNT, 19900),  monthlyRuns: num(env.PLAN_STARTER_RUNS, 100) },
      pro:        { amount: num(env.PLAN_PRO_AMOUNT, 44900),     monthlyRuns: num(env.PLAN_PRO_RUNS, 500) },
      enterprise: { amount: 0,                                    monthlyRuns: num(env.PLAN_ENTERPRISE_RUNS, 2000) },
    },
  };
  cfg.emailEnabled = !!(cfg.resendApiKey && cfg.emailFrom);
  return cfg;
}

const REQUIRED = [
  ['databaseUrl', 'DATABASE_URL'],
  ['appSecret', 'APP_SECRET'],
];

export function assertConfig(cfg) {
  const missing = REQUIRED.filter(([k]) => !cfg[k]).map(([, name]) => name);
  if (!cfg.anthropicKey && !(cfg.nexgenKey && cfg.nexgenBaseUrl)) {
    missing.push('ANTHROPIC_API_KEY (or NEXGEN_API_KEY + NEXGEN_BASE_URL)');
  }
  if (missing.length) {
    throw new Error('Missing required environment variables: ' + missing.join(', '));
  }
  if (cfg.appSecret.length < 32) {
    throw new Error('APP_SECRET must be at least 32 characters (generate one with: openssl rand -hex 32)');
  }
  if (cfg.emailEnabled && !cfg.appUrl) {
    // Never build email links from the request's Host header (host-header injection).
    throw new Error('APP_URL is required when email (RESEND_API_KEY + EMAIL_FROM) is enabled');
  }
}

/** Map a completed checkout's pre-discount amount (cents) to a plan name. */
export function planFromAmount(cfg, amountCents) {
  if (amountCents && amountCents === cfg.plans.starter.amount) return 'starter';
  if (amountCents && amountCents === cfg.plans.pro.amount) return 'pro';
  return 'enterprise';
}
