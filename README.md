# NexGen AI

Multi-agent AI product (Research → Analysis → Action → Quality). Node/Express backend, Render Postgres, own login + roles, Stripe payment wall, Anthropic key kept server-side.

## Pages
`/` is the marketing page, `/app` is the product, `/admin` is the admin panel. Email links (`/?verify=`, `/?reset=`) and the Stripe return (`/?checkout=success`) land on `/` and are forwarded to `/app` automatically.

## Deploy on Render
1. Create a Render Postgres database; copy its **Internal Database URL**.
2. On the web service set: `DATABASE_URL`, `APP_SECRET` (`openssl rand -hex 32`; never change later), `APP_URL`, `ANTHROPIC_API_KEY`, and for email `RESEND_API_KEY`, `EMAIL_FROM`, `ADMIN_EMAILS`. Or use the Blueprint (`render.yaml`), which wires the database and `APP_SECRET`.
3. Remove the old `SUPABASE_*` variables; they are no longer used.
4. Tables are created automatically on boot.

## Email (Resend)
Verify your sending domain in Resend; `EMAIL_FROM` must use it. Email powers verification, password reset, and admin promotion via `ADMIN_EMAILS`.

## Admin access
Sign up with an email listed in `ADMIN_EMAILS`, verify it, and an **Admin** button appears (`/admin`). Without email configured, run `npm run make-admin -- you@domain.com` against the database.
Admins can search users, change roles, suspend, grant/cancel plans, reset MFA, sign users out, and view the audit log.

## Security
Server-side sessions (HttpOnly cookie), scrypt passwords, lockout, CSRF origin check, optional TOTP MFA with recovery codes.

## Stripe (optional while testing)
The payment wall is OFF until `STRIPE_SECRET_KEY` is set (every signed-in user gets Pro access). Force with `REQUIRE_PAYMENT=true|false`.
Without the Stripe keys the app runs with payments off; new users hit the payment wall and an admin grants plans from /admin.
Payment Links must carry `client_reference_id` (the app appends the user id). Webhook endpoint: `APP_URL/api/stripe/webhook` (events `checkout.session.completed`, `customer.subscription.*`). Success redirect: `APP_URL/?checkout=success`.

## NexGen Lab as the AI backend (optional)
Set `NEXGEN_BASE_URL` (your NexGen service URL) and `NEXGEN_API_KEY` (nxr_sk_...) instead of `ANTHROPIC_API_KEY`. The app calls `POST /v1/chat/stream` and translates its stream. If `ANTHROPIC_API_KEY` is also set, Anthropic is used.

### Web search (optional)
Set `NEXGEN_WEB_SEARCH=true` to ask the NexGen service to search the web for the Research Agent. The NexGen service must have `BRAVE_API_KEY` set and the organisation must be on a paid plan; if not, runs automatically continue without search. The marketing page only says search is available after a run has actually gone through with it on.

## Important
Rotate the Anthropic key that was hardcoded in the original HTML file.

## Develop
`npm install && npm test` (pg-mem; set `TEST_DATABASE_URL` for real Postgres), `npm start`.


## Docs
- [Architecture](docs/ARCHITECTURE.md) · [Operations runbook](docs/RUNBOOK.md) · [API](docs/API.md)
- `npm test` (CI on every PR) and `npm run eval` (live regression evals, see runbook).
