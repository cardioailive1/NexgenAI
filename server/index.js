import Stripe from 'stripe';
import { loadConfig, assertConfig } from './config.js';
import { createPool, migrate } from './db.js';
import { createStore } from './store.js';
import { createMailer, nullMailer } from './mailer.js';
import { createApp } from './app.js';

const cfg = loadConfig();
assertConfig(cfg); // fail fast with a clear message if the environment is incomplete

const pool = createPool(cfg);
await migrate(pool); // creates / updates tables on every boot (idempotent)

const store = createStore(pool);
const stripe = cfg.stripeSecretKey ? new Stripe(cfg.stripeSecretKey) : null;
if (!stripe || !cfg.stripeWebhookSecret) {
  console.warn('[config] Stripe not configured: payments are OFF. Grant plans from the admin panel.');
}
const mailer = cfg.emailEnabled ? createMailer(cfg) : nullMailer;

if (!cfg.emailEnabled) {
  console.warn('[config] RESEND_API_KEY / EMAIL_FROM not set: email verification and password reset are DISABLED, ' +
    'and ADMIN_EMAILS is ignored. Promote an admin with: npm run make-admin -- you@example.com');
}
if (!cfg.appUrl) console.warn('[config] APP_URL is not set (needed for billing-portal return links).');

console.log(`[config] AI backend: ${!cfg.anthropicKey && cfg.nexgenKey && cfg.nexgenBaseUrl ? 'NexGen Lab @ ' + cfg.nexgenBaseUrl : 'Anthropic'}`);
if (!cfg.paymentsRequired) console.warn('[config] Payment wall is OFF: every signed-in user gets Pro access. Set Stripe keys (or REQUIRE_PAYMENT=true) to turn it on.');

const app = createApp({ cfg, store, stripe, mailer });

const server = app.listen(cfg.port, '0.0.0.0', () => {
  console.log(`NexGen AI listening on :${cfg.port} (${cfg.nodeEnv}) model=${cfg.model} email=${cfg.emailEnabled ? 'on' : 'off'}`);
});

// Drop expired sessions / tokens now and hourly.
const purge = () => store.purgeExpired().catch((e) => console.error('[db] purge failed:', e.message));
purge();
setInterval(purge, 3600_000).unref();

// Render sends SIGTERM on deploy; let in-flight streams finish briefly.
const shutdown = (sig) => {
  console.log(`${sig} received, shutting down`);
  server.close(async () => { await pool.end().catch(() => {}); process.exit(0); });
  setTimeout(() => process.exit(0), 25_000).unref();
};
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
