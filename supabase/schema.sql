-- NexGen AI — database schema
-- Run once in Supabase → SQL Editor.
-- RLS is enabled with NO policies on every table: the browser (anon/authenticated
-- keys) cannot read or write them. Only the server, using the service-role key, can.

create table if not exists public.subscriptions (
  user_id                uuid primary key references auth.users(id) on delete cascade,
  plan                   text not null check (plan in ('starter','pro','enterprise')),
  status                 text not null,            -- active | past_due | canceled | ...
  stripe_customer_id     text,
  stripe_subscription_id text,
  current_period_end     timestamptz,
  created_at             timestamptz not null default now(),
  updated_at             timestamptz not null default now()
);
create index if not exists subscriptions_customer_idx on public.subscriptions (stripe_customer_id);

create table if not exists public.runs (
  id            bigint generated always as identity primary key,
  user_id       uuid not null references auth.users(id) on delete cascade,
  model         text,
  status        text not null default 'started',   -- started | ok | error
  input_tokens  integer,
  output_tokens integer,
  created_at    timestamptz not null default now()
);
create index if not exists runs_user_created_idx on public.runs (user_id, created_at desc);

create table if not exists public.stripe_events (
  id         text primary key,
  type       text,
  created_at timestamptz not null default now()
);

alter table public.subscriptions enable row level security;
alter table public.runs          enable row level security;
alter table public.stripe_events enable row level security;
