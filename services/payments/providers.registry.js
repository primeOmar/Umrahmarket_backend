// services/payments/providers.registry.js
// Which payment providers checkout offers, in what order (PAYMENTS_MASTER_PLAN.md §2).
//
// Source of truth is the payment_providers table (admin-managed). Until that
// migration has been applied, or if it can't be read, the built-in defaults
// below are used. They mirror today's checkout exactly: only PesaPal card is
// offered. The direct M-Pesa button is currently commented out in BookingFlow.jsx
// (customers reach M-Pesa through Pesapal's own page). Its /api/payments/mpesa
// endpoints keep working; this list only drives what checkout shows.
// Paystack is off. So deploying this code before the migration changes nothing.
//
// This registry only controls what checkout SHOWS. It never disables a provider's
// callback/IPN/webhook endpoints: in-flight and historical payments always settle.

import { supabaseAdmin } from '../../config/supabase.js';

const CACHE_MS = 30_000;

export const DEFAULT_PROVIDERS = Object.freeze([
  { code: 'pesapal',   display_name: 'Card (Pesapal)', enabled: true,  checkout_priority: 1 },
  { code: 'safaricom', display_name: 'M-Pesa',         enabled: false, checkout_priority: 2 },
  { code: 'paystack',  display_name: 'Paystack',       enabled: false, checkout_priority: 3 },
]);

// Static facts per provider: the checkout step the frontend uses, the
// currencies it can take, the env it needs, and whether the flow is built yet.
const PROVIDER_META = Object.freeze({
  pesapal: {
    method: 'card', currencies: ['KES', 'USD'], implemented: true,
    env: ['PESAPAL_CONSUMER_KEY', 'PESAPAL_CONSUMER_SECRET', 'PESAPAL_IPN_URL', 'PESAPAL_CALLBACK_URL'],
  },
  safaricom: {
    method: 'mpesa', currencies: ['KES'], implemented: true,
    env: ['MPESA_CONSUMER_KEY', 'MPESA_CONSUMER_SECRET', 'MPESA_SHORTCODE', 'MPESA_PASSKEY', 'MPESA_CALLBACK_URL'],
  },
  paystack: {
    method: 'paystack', currencies: ['KES', 'USD'], implemented: true,
    // Still off by default: needs payment_providers.enabled = true (admin) + keys.
    env: ['PAYSTACK_SECRET_KEY', 'PAYSTACK_CALLBACK_URL'],
  },
});

let cache = { at: 0, rows: null, source: null };

export function invalidateProviderCache() {
  cache = { at: 0, rows: null, source: null };
}

/** All providers with their DB (or default) settings. Never throws. */
export async function listProviders({ db = supabaseAdmin, now = Date.now() } = {}) {
  if (cache.rows && now - cache.at < CACHE_MS) return { providers: cache.rows, source: cache.source };

  let rows = null;
  let source = 'defaults';
  try {
    const { data, error } = await db
      .from('payment_providers')
      .select('code, display_name, enabled, checkout_priority, commission_config, fee_config, settlement_mode, updated_at');
    if (!error && Array.isArray(data) && data.length) {
      rows = data;
      source = 'database';
    }
  } catch { /* fall back to defaults */ }

  // Any provider missing from the table keeps its default (PesaPal stays on).
  const byCode = new Map(DEFAULT_PROVIDERS.map((p) => [p.code, { ...p }]));
  for (const r of rows || []) if (byCode.has(r.code)) byCode.set(r.code, { ...byCode.get(r.code), ...r });

  const merged = [...byCode.values()]
    .map((p) => ({ ...p, ...PROVIDER_META[p.code] }))
    .sort((a, b) => a.checkout_priority - b.checkout_priority);

  cache = { at: now, rows: merged, source };
  return { providers: merged, source };
}

const missingEnv = (p) => p.env.filter((k) => !process.env[k]);

/** Providers the customer can choose right now for `currency`, in priority order. */
export async function checkoutOptions({ currency = 'KES', db } = {}) {
  const cur = String(currency).toUpperCase();
  const { providers, source } = await listProviders({ db });
  const options = providers
    .filter((p) => p.enabled && p.implemented && p.currencies.includes(cur) && missingEnv(p).length === 0)
    .map((p) => ({
      code: p.code,
      displayName: p.display_name,
      method: p.method,
      currencies: p.currencies,
      priority: p.checkout_priority,
    }));
  return { currency: cur, options, source };
}
