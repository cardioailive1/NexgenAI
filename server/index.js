import Stripe from 'stripe';
import { loadConfig, assertConfig } from './config.js';
import { createStore } from './store.js';
import { createApp } from './app.js';

const cfg = loadConfig();
assertConfig(cfg); // fail fast with a clear message if the environment is incomplete

const store = createStore(cfg);
const stripe = new Stripe(cfg.stripeSecretKey);
const app = createApp({ cfg, store, stripe });

const server = app.listen(cfg.port, '0.0.0.0', () => {
  console.log(`NexGen AI listening on :${cfg.port} (${cfg.nodeEnv}) model=${cfg.model}`);
});

// Render sends SIGTERM on deploy; let in-flight streams finish briefly.
const shutdown = (sig) => {
  console.log(`${sig} received, shutting down`);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 25_000).unref();
};
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
