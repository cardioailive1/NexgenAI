# NexGen AI

Multi-agent AI workspace (Research → Analysis → Action → Quality) by Corverxis Technologies.

```
Browser (public/index.html)
   │  Supabase Auth (sign-in, MFA)                 ← browser talks to Supabase directly
   │  Authorization: Bearer <supabase access token>
   ▼
Express server (server/)  ──►  Anthropic API   (key lives only here)
   │        ▲
   │        └── Stripe webhook  (marks the user as paid)
   ▼
Supabase Postgres: subscriptions · runs · stripe_events
```

* **The browser never sees the Anthropic key** and can't mark itself as paid — only the
  Stripe webhook (signature-verified, service-role key) writes subscription state.
* `/api/run` checks, in order: valid session → active plan → monthly quota → per-minute rate
  limit → input validation, then streams the model response through.
* Anthropic / billing / credit errors are logged server-side and shown to customers only as
  *"try again later or contact support@corverxis.com"*.

## Deploy on Render

### 1. Supabase
1. Run `supabase/schema.sql` in **SQL Editor**.
2. **Project Settings → API**: copy the URL, the publishable/anon key and the **service_role** key.
3. **Authentication → URL Configuration**: set Site URL to your Render URL
   (and add it to Redirect URLs) so confirmation / reset emails link back correctly.
4. In `public/index.html` the Supabase URL + publishable key are hardcoded in the auth script
   (`SURL` / `SKEY`). The publishable key is public by design — update them there if you use a
   different project.

### 2. Stripe
1. For each Payment Link (Starter / Pro / Enterprise) use a **recurring** price, then set
   **After payment → Don't show confirmation page → Redirect customers to your website**:
   `https://YOUR-APP.onrender.com/?checkout=success`
2. **Developers → Webhooks → Add endpoint**
   `https://YOUR-APP.onrender.com/api/stripe/webhook`, events:
   `checkout.session.completed`, `customer.subscription.created`,
   `customer.subscription.updated`, `customer.subscription.deleted`.
   Copy the signing secret → `STRIPE_WEBHOOK_SECRET`.
3. **Settings → Billing → Customer portal**: activate it (used by the in-app **Billing** button).
4. The Payment Link URLs are hardcoded in `public/index.html` (search for `buy.stripe.com`).
   If you create new links, swap them there. Plans are recognised by price:
   `PLAN_STARTER_AMOUNT` / `PLAN_PRO_AMOUNT` (cents); anything else counts as Enterprise.

> The app appends `client_reference_id=<user id>` to each checkout link — that's how a
> payment is matched to an account. Don't strip it.

### 3. Render
1. Push this folder to a Git repo → **New + → Blueprint** → select the repo (uses `render.yaml`).
2. Fill the env vars marked `sync: false` (see `.env.example`).
3. Deploy. Check `https://YOUR-APP.onrender.com/healthz`.

Use a paid instance type: free instances sleep, which breaks long streaming runs and webhooks.

## Local development
```bash
cp .env.example .env     # fill in; use Stripe *test* keys
npm install
npx stripe listen --forward-to localhost:10000/api/stripe/webhook   # prints whsec_...
node --env-file=.env server/index.js
```
Run tests (no external services needed): `npm test`

## Operations
* **Plans / quotas**: monthly run allowance per plan via `PLAN_*_RUNS`; resets on the 1st (UTC).
* **Model**: `ANTHROPIC_MODEL`. **Output length**: `MAX_OUTPUT_TOKENS`.
* **Support email** shown to customers: `SUPPORT` in `server/app.js`.
* Rotate any API key that has ever been committed to a page or repo — including the one that
  was embedded in earlier versions of `index.html`.
