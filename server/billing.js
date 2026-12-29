// Subscription entitlement + Stripe webhook handling.
import { planFromAmount } from './config.js';

const GRACE_MS = 2 * 24 * 60 * 60 * 1000; // tolerate slow renewal webhooks
const ONE_TIME_ACCESS_MS = 30 * 24 * 60 * 60 * 1000; // for one-time (non-recurring) payment links

/** Does this subscription row currently entitle the user to run agents? */
export function isActive(sub, now = Date.now()) {
  if (!sub || sub.status !== 'active') return false;
  if (sub.current_period_end) {
    const end = new Date(sub.current_period_end).getTime();
    if (Number.isFinite(end) && end + GRACE_MS < now) return false;
  }
  return true;
}

export function monthStartIso(now = new Date()) {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1)).toISOString();
}

export function nextMonthStartIso(now = new Date()) {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1)).toISOString();
}

function mapStripeStatus(s) {
  if (s === 'active' || s === 'trialing') return 'active';
  if (s === 'past_due' || s === 'unpaid') return 'past_due';
  if (s === 'canceled' || s === 'incomplete_expired') return 'canceled';
  return s || 'inactive';
}

function periodEnd(sub) {
  // Newer Stripe API versions moved current_period_end onto the subscription item.
  const secs = sub.current_period_end
    ?? (sub.items && sub.items.data && sub.items.data[0] && sub.items.data[0].current_period_end);
  return secs ? new Date(secs * 1000).toISOString() : null;
}

/**
 * Apply a verified Stripe event to the database.
 * Returns a short string describing what happened (for logs).
 */
export async function handleStripeEvent(event, { store, stripe, cfg, log = console }) {
  switch (event.type) {
    case 'checkout.session.completed': {
      const s = event.data.object;
      const userId = s.client_reference_id;
      if (!userId) {
        log.warn(`[stripe] checkout ${s.id} has no client_reference_id; cannot link to a user`);
        return 'skipped: no client_reference_id';
      }
      if (s.payment_status !== 'paid' && s.payment_status !== 'no_payment_required') {
        return `skipped: payment_status=${s.payment_status}`;
      }
      if (cfg.pack && s.mode !== 'subscription' && s.amount_subtotal === cfg.pack.amount) {
        const added = await store.addRunPack(userId, cfg.pack.runs, s.id);
        return added ? `added ${cfg.pack.runs} extra runs for ${userId}` : 'ignored: pack already credited';
      }
      const plan = planFromAmount(cfg, s.amount_subtotal);
      let status = 'active';
      let end;
      if (s.mode === 'subscription' && s.subscription) {
        const sub = await stripe.subscriptions.retrieve(s.subscription);
        status = mapStripeStatus(sub.status);
        end = periodEnd(sub);
      } else {
        end = new Date(Date.now() + ONE_TIME_ACCESS_MS).toISOString();
      }
      await store.upsertSubscription({
        user_id: userId,
        plan,
        status,
        stripe_customer_id: s.customer || null,
        stripe_subscription_id: s.subscription || null,
        current_period_end: end,
      });
      return `activated ${plan} for ${userId}`;
    }

    case 'customer.subscription.created':
    case 'customer.subscription.updated':
    case 'customer.subscription.deleted': {
      const sub = event.data.object;
      const row = await store.findSubscriptionByCustomer(sub.customer);
      if (!row) return 'skipped: no matching subscription row yet';
      const status = event.type === 'customer.subscription.deleted'
        ? 'canceled'
        : mapStripeStatus(sub.status);
      await store.upsertSubscription({
        ...row,
        status,
        stripe_subscription_id: sub.id,
        current_period_end: periodEnd(sub) || row.current_period_end,
      });
      return `subscription ${sub.id} -> ${status}`;
    }

    default:
      return 'ignored';
  }
}
