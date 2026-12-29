# NexGen AI — operations runbook

## Environments
| | Production | Staging (optional) |
|---|---|---|
| Render service | `nexgen-ai` | `nexgen-ai-staging` (see commented block in render.yaml) |
| Branch | `main` | `staging` |
| `APP_ENV` | `production` | `staging` (shows an orange banner, `noindex`) |
| Database | `nexgen-db` | `nexgen-db-staging` |

**Release flow:** open a PR → CI runs `npm test` → merge → (if using staging) push `main` to `staging`, run
`BASE_URL=<staging url> EVAL_API_KEY=<key> npm run eval`, then promote. Production auto-deploys from `main`.

## Health and monitoring
- `GET /healthz` liveness. `GET /readyz` checks the database and reports env + backend (`anthropic`/`nexgen`).
- Admin → **Monitoring**: runs, error rate, p50/p95 latency, tokens, API usage, recent failures (14 days).
- Render logs: every API call logs one JSON line `{"evt":"http","id","method","path","status","ms"}`. Send the
  `X-Request-Id` a customer reports (responses include it) to find the exact request.
- Provider problems appear as `[nexgen] upstream <status> …` or `[anthropic] …` in logs only.

## Common incidents
| Symptom | Likely cause | Fix |
|---|---|---|
| Customers see "unable to process your request" | upstream auth/credit/outage | Check logs for `[nexgen]`/`[anthropic]`; fix key or top up the provider; Monitoring shows error spike |
| App won't start on Render | missing env var | Log names it. Needs `DATABASE_URL`, `APP_SECRET`, and `ANTHROPIC_API_KEY` or `NEXGEN_API_KEY`+`NEXGEN_BASE_URL` |
| Nobody can sign in after deploy | `APP_SECRET` changed | Restore the old value (it encrypts MFA secrets) |
| Verification/reset emails missing | Resend not configured/verified domain | Set `RESEND_API_KEY`, `EMAIL_FROM`, `APP_URL` |
| Web search not working | NexGen service lacks `BRAVE_API_KEY` or plan blocks it | App falls back to no search automatically |
| Customer says they were charged / no access | payment wall on, subscription not synced | Admin → Users → set subscription manually; check Stripe webhook |
| Locked-out admin | — | `npm run make-admin -- you@company.com` in a Render shell |

## Routine tasks
- **Rotate a provider key:** change the env var on Render, redeploy, confirm `/readyz` and a test run.
- **Revoke a customer API key:** ask them to revoke in the app; or `update api_keys set revoked_at = now() where id = …`.
- **Custom-build enquiries:** reviewed in Admin (if enabled) and answered by email.
- **Backups:** Render Postgres automated backups (plan dependent). Export before any destructive migration.
- **Schema changes:** edit `db/schema.sql` with `if not exists` / `add column if not exists`; it is applied at every boot.

## Regression evals
`evals/cases.json` holds golden cases (structure, relevance, no provider-detail leakage, latency). Run
`npm run eval` against staging before releases. Add a case whenever a bug is fixed.

## Connectors
| Symptom | Fix |
|---|---|
| Customer: "rejected the saved credentials" | Their token expired/lacks scope — they edit the connection (remove and re-add) |
| "That address is not allowed" | The REST base URL resolves to a private/internal address (by design) |
| Delivery fails | Slack/webhook URL revoked, or their endpoint is returning non-2xx; the run itself still succeeds |
Connector errors that are not customer-fixable are logged as `[connectors] … failed`. Rotating `APP_SECRET` makes saved connections unreadable — customers must re-add them.

## Extra-run packs
Customers who exhaust their monthly allowance can buy a pack (default 50 runs for $99, `PACK_AMOUNT`/`PACK_RUNS`). Create a **one-time** Stripe Payment Link at exactly `PACK_AMOUNT` and set `PAYMENT_LINK_PACK`. The webhook credits the pack by checkout id (replays are ignored). Pack runs are used only after the plan allowance is gone; failed runs are not deducted. Balance = packs bought minus successful pack runs (`run_packs`, `runs.from_pack`).
