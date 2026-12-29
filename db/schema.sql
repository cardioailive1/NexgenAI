-- NexGen AI — database schema (PostgreSQL 13+).
-- Applied automatically on server start (see server/db.js); every statement is idempotent.

create table if not exists users (
  id              uuid primary key,
  email           text not null unique,              -- always stored lower-case
  name            text not null,
  password_hash   text not null,
  role            text not null default 'user' check (role in ('user','admin')),
  status          text not null default 'active' check (status in ('active','suspended')),
  email_verified  boolean not null default false,
  totp_secret     text,                              -- AES-256-GCM encrypted
  totp_enabled    boolean not null default false,
  totp_last_step  bigint,                            -- replay protection
  failed_logins   integer not null default 0,
  locked_until    timestamptz,
  created_at      timestamptz not null default now(),
  last_login_at   timestamptz
);

create table if not exists sessions (
  token_hash  text primary key,                      -- sha256 of the cookie value
  user_id     uuid not null references users(id) on delete cascade,
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null,
  ip          text,
  user_agent  text
);
create index if not exists sessions_user_idx on sessions (user_id);
create index if not exists sessions_expires_idx on sessions (expires_at);

-- One-time tokens for email verification and password reset (stored hashed).
create table if not exists auth_tokens (
  token_hash  text primary key,
  user_id     uuid not null references users(id) on delete cascade,
  type        text not null check (type in ('verify','reset')),
  expires_at  timestamptz not null,
  used_at     timestamptz,
  created_at  timestamptz not null default now()
);
create index if not exists auth_tokens_user_idx on auth_tokens (user_id, type);

create table if not exists recovery_codes (
  id         bigserial primary key,
  user_id    uuid not null references users(id) on delete cascade,
  code_hash  text not null,
  used_at    timestamptz
);
create index if not exists recovery_codes_user_idx on recovery_codes (user_id);

create table if not exists subscriptions (
  user_id                uuid primary key references users(id) on delete cascade,
  plan                   text not null check (plan in ('starter','pro','enterprise')),
  status                 text not null,              -- active | past_due | canceled | ...
  source                 text not null default 'stripe',   -- stripe | admin
  stripe_customer_id     text,
  stripe_subscription_id text,
  current_period_end     timestamptz,
  created_at             timestamptz not null default now(),
  updated_at             timestamptz not null default now()
);
create index if not exists subscriptions_customer_idx on subscriptions (stripe_customer_id);

create table if not exists runs (
  id            bigserial primary key,
  user_id       uuid not null references users(id) on delete cascade,
  model         text,
  status        text not null default 'started',     -- started | ok | error | aborted
  input_tokens  integer,
  output_tokens integer,
  created_at    timestamptz not null default now()
);
create index if not exists runs_user_created_idx on runs (user_id, created_at);

create table if not exists run_history (
  id         bigserial primary key,
  user_id    uuid not null references users(id) on delete cascade,
  query      text not null,
  content    text not null,
  created_at timestamptz not null default now()
);
create index if not exists run_history_user_idx on run_history (user_id, created_at);

create table if not exists stripe_events (
  id         text primary key,
  type       text,
  created_at timestamptz not null default now()
);

-- Every administrative action is recorded here.
create table if not exists audit_log (
  id         bigserial primary key,
  actor_id   uuid,
  action     text not null,
  target_id  uuid,
  meta       text,                                   -- JSON string
  created_at timestamptz not null default now()
);
create index if not exists audit_created_idx on audit_log (created_at);

-- Observability: how long each run took and where it came from (web app or API key).
alter table runs add column if not exists duration_ms integer;
alter table runs add column if not exists source text not null default 'web';
create index if not exists runs_created_idx on runs (created_at);

-- Personal API keys for integrations (only a SHA-256 hash is stored).
create table if not exists api_keys (
  id           bigserial primary key,
  user_id      uuid not null references users(id) on delete cascade,
  name         text not null,
  prefix       text not null,
  key_hash     text not null unique,
  created_at   timestamptz not null default now(),
  last_used_at timestamptz,
  revoked_at   timestamptz
);
create index if not exists api_keys_user_idx on api_keys (user_id);
-- Custom agent-build enquiries from the public landing page.
create table if not exists scoping_requests (
  id         bigserial primary key,
  name       text not null,
  email      text not null,
  company    text,
  details    text not null,
  status     text not null default 'new',            -- new | contacted | closed
  created_at timestamptz not null default now()
);
create index if not exists scoping_created_idx on scoping_requests (created_at);


-- Extra-run packs bought on top of a plan (one row per paid checkout; ref makes webhook replays harmless).
create table if not exists run_packs (
  id         bigserial primary key,
  user_id    uuid not null references users(id) on delete cascade,
  runs       integer not null,
  ref        text unique,
  created_at timestamptz not null default now()
);
create index if not exists run_packs_user_idx on run_packs (user_id);
alter table runs add column if not exists from_pack boolean not null default false;

-- Live connectors: a customer's own credentials for third-party tools (encrypted with APP_SECRET).
create table if not exists connections (
  id           bigserial primary key,
  user_id      uuid not null references users(id) on delete cascade,
  kind         text not null,
  name         text not null,
  config_enc   text not null,
  created_at   timestamptz not null default now(),
  last_used_at timestamptz
);
create index if not exists connections_user_idx on connections (user_id);
