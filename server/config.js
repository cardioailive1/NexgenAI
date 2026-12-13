// Central configuration. Reads from environment, validates in production.

const num = (v, d) => {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : d;
};

export function loadConfig(env = process.env) {
  const cfg = {
    nodeEnv: env.NODE_ENV || 'development',
    port: num(env.PORT, 10000),
    appUrl: (env.APP_URL || '').replace(/\/$/, ''),

    anthropicKey: env.ANTHROPIC_API_KEY || '',
    anthropicBaseUrl: (env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com').replace(/\/$/, ''),
    model: env.ANTHROPIC_MODEL || 'claude-sonnet-4-6',
    maxOutputTokens: num(env.MAX_OUTPUT_TOKENS, 8000),

    supabaseUrl: env.SUPABASE_URL || '',
    supabaseAnonKey: env.SUPABASE_ANON_KEY || '',
    supabaseServiceKey: env.SUPABASE_SERVICE_ROLE_KEY || '',

    stripeSecretKey: env.STRIPE_SECRET_KEY || '',
    stripeWebhookSecret: env.STRIPE_WEBHOOK_SECRET || '',

    runsPerMinute: num(env.RUNS_PER_MINUTE, 6),
    maxConcurrentRuns: num(env.MAX_CONCURRENT_RUNS, 2),

    plans: {
      starter:    { amount: num(env.PLAN_STARTER_AMOUNT, 9900),  monthlyRuns: num(env.PLAN_STARTER_RUNS, 50) },
      pro:        { amount: num(env.PLAN_PRO_AMOUNT, 29900),     monthlyRuns: num(env.PLAN_PRO_RUNS, 300) },
      enterprise: { amount: 0,                                    monthlyRuns: num(env.PLAN_ENTERPRISE_RUNS, 2000) },
    },
  };
  return cfg;
}

const REQUIRED = [
  ['anthropicKey', 'ANTHROPIC_API_KEY'],
  ['supabaseUrl', 'SUPABASE_URL'],
  ['supabaseAnonKey', 'SUPABASE_ANON_KEY'],
  ['supabaseServiceKey', 'SUPABASE_SERVICE_ROLE_KEY'],
  ['stripeSecretKey', 'STRIPE_SECRET_KEY'],
  ['stripeWebhookSecret', 'STRIPE_WEBHOOK_SECRET'],
];

export function assertConfig(cfg) {
  const missing = REQUIRED.filter(([k]) => !cfg[k]).map(([, name]) => name);
  if (missing.length) {
    throw new Error('Missing required environment variables: ' + missing.join(', '));
  }
}

/** Map a completed checkout's pre-discount amount (cents) to a plan name. */
export function planFromAmount(cfg, amountCents) {
  if (amountCents && amountCents === cfg.plans.starter.amount) return 'starter';
  if (amountCents && amountCents === cfg.plans.pro.amount) return 'pro';
  return 'enterprise';
}
