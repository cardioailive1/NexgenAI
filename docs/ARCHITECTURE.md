# NexGen AI — architecture

```
Browser ──► Express (server/app.js) ──► AI backend (Anthropic, or NexGen Lab)
              │  ├─ /           marketing page          (public/index.html)
              │  ├─ /app        the product             (public/app.html)
              │  ├─ /admin      admin panel             (public/admin.html)
              │  ├─ /api/run    web app run  (SSE stream)
              │  ├─ /api/v1/run integration run (Bearer API key → JSON)
              │  └─ /api/*      auth, history, keys, admin, billing, scoping
              └──► Postgres (db/schema.sql, applied automatically at boot)
```

## The four-agent pipeline (orchestration)
Every run sends one request to the AI backend with `SYSTEM_PROMPT` (server/app.js). The model works
as four named agents in order — **Research → Analysis → Action → Quality** — and marks each stage with
a `## RESEARCH_AGENT` style header; the app parses those headers to show live stage progress and the final
deliverable. The Quality stage checks and caveats the Action output. Web search is an optional tool
(`NEXGEN_WEB_SEARCH=true`) with automatic fallback when the backend lacks it.

## Provider selection
`ANTHROPIC_API_KEY` wins if set; otherwise `NEXGEN_API_KEY` + `NEXGEN_BASE_URL`. `nxg-…` keys use the streaming
endpoint, `nxr_sk_…` console keys use the JSON endpoint (server/nexgen.js re-emits it as a stream). Provider
errors are logged and never shown to customers; they only see the support message.

## Data
users, sessions (hashed tokens), subscriptions, runs (status, tokens, duration, source), run_history,
api_keys (hashed), audit_log, scoping_requests, auth_tokens. No passwords, keys or prompts are logged.

## Access control
Roles `user` / `admin`. Admin routes sit behind `requireUser` + `requireRole('admin')`. Browsers can never mark
themselves paid: entitlement is computed server-side from `subscriptions` (or the payment wall is off).
Failed runs do not consume a customer's monthly allowance.

## Integrations
Customers create personal API keys (app → **API**) and call `POST /api/v1/run`. See docs/API.md.

## Live connectors (server/connectors.js)
Customers add connections with their own credentials (app → **Connections**): HubSpot, GitHub, Notion (read),
any HTTPS REST API (read), Slack incoming webhook and signed webhooks (send results). Credentials are encrypted
with `APP_SECRET` (AES-256-GCM), never returned to the browser and never sent to the model.
A run may include `context: [{connectionId, op, params}]` (data is fetched server-side and added to the prompt inside a
fenced `<connected_data>` block marked as untrusted) and `deliver: {connectionId}` (result is posted after the run).
All outbound calls use `safeFetch`: https only, public IPs only (DNS checked), no redirects, 10 s timeout, 150 KB cap.
To add a connector, add an entry to `CONNECTORS` with `fields`, `reads` and `read()` and/or `write()`, plus a test.
