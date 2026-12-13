// Supabase-backed data access. All writes use the service-role key and happen
// only on the server, so browsers can never grant themselves a subscription.
import { createClient } from '@supabase/supabase-js';

export function createStore(cfg) {
  const admin = createClient(cfg.supabaseUrl, cfg.supabaseServiceKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const fail = (what, error) => {
    const e = new Error(`${what}: ${error.message || error}`);
    e.cause = error;
    throw e;
  };

  return {
    /** Verify a Supabase access token. Returns {id,email} or null. */
    async getUserByToken(token) {
      const { data, error } = await admin.auth.getUser(token);
      if (error || !data || !data.user) return null;
      return { id: data.user.id, email: data.user.email || '' };
    },

    async getSubscription(userId) {
      const { data, error } = await admin
        .from('subscriptions').select('*').eq('user_id', userId).maybeSingle();
      if (error) fail('getSubscription', error);
      return data;
    },

    async findSubscriptionByCustomer(customerId) {
      const { data, error } = await admin
        .from('subscriptions').select('*').eq('stripe_customer_id', customerId).maybeSingle();
      if (error) fail('findSubscriptionByCustomer', error);
      return data;
    },

    async upsertSubscription(row) {
      const { error } = await admin
        .from('subscriptions')
        .upsert({ ...row, updated_at: new Date().toISOString() }, { onConflict: 'user_id' });
      if (error) fail('upsertSubscription', error);
    },

    async countRunsSince(userId, sinceIso) {
      const { count, error } = await admin
        .from('runs').select('id', { count: 'exact', head: true })
        .eq('user_id', userId).gte('created_at', sinceIso);
      if (error) fail('countRunsSince', error);
      return count || 0;
    },

    /** Returns the new run id. */
    async createRun(userId, model) {
      const { data, error } = await admin
        .from('runs').insert({ user_id: userId, model, status: 'started' }).select('id').single();
      if (error) fail('createRun', error);
      return data.id;
    },

    async finishRun(runId, patch) {
      const { error } = await admin.from('runs').update(patch).eq('id', runId);
      if (error) fail('finishRun', error);
    },

    /** Idempotency for Stripe webhooks. Returns true if this event is new. */
    async claimStripeEvent(eventId, type) {
      const { error } = await admin.from('stripe_events').insert({ id: eventId, type });
      if (!error) return true;
      if (error.code === '23505') return false; // already processed
      fail('claimStripeEvent', error);
    },

    async releaseStripeEvent(eventId) {
      await admin.from('stripe_events').delete().eq('id', eventId);
    },

    async ping() {
      const { error } = await admin.from('subscriptions').select('user_id', { head: true, count: 'exact' }).limit(1);
      if (error) fail('ping', error);
      return true;
    },
  };
}
