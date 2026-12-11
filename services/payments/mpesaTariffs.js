// services/payments/mpesaTariffs.js
// Safaricom M-Pesa (Daraja) transaction fee the PILGRIM pays on top of the
// amount, from the admin-configured tariff bands (provider_tariffs, kind
// 'collection'; Superadmin → Payments → M-Pesa tariffs). Used by direct M-Pesa
// checkout and by pay-in-bits M-Pesa deposits, so both charge the same fee.
// No band for an amount → the payment is refused, never guessed.
import { supabaseAdmin } from '../../config/supabase.js';
import { findTariff } from './financials.js';

const CACHE_MS = 60_000;
let cache = { at: 0, rows: null };
export function invalidateTariffCache() { cache = { at: 0, rows: null }; }

/** All Safaricom tariff rows (collection + disbursement). Throws on DB error. */
export async function loadSafaricomTariffs({ fresh = false } = {}) {
  if (!fresh && cache.rows && Date.now() - cache.at < CACHE_MS) return cache.rows;
  const { data, error } = await supabaseAdmin
    .from('provider_tariffs')
    .select('kind, min_amount, max_amount, fee, version, effective_from')
    .eq('provider', 'safaricom');
  if (error) throw error;
  cache = { at: Date.now(), rows: data || [] };
  return cache.rows;
}

/** Whole-shilling M-Pesa fee for `amountKes`; throws FinancialsError TARIFF_NOT_CONFIGURED. */
export function mpesaFeeFrom(tariffs, amountKes, at = new Date()) {
  return Math.round(findTariff(tariffs, 'collection', Math.round(Number(amountKes)), at).fee);
}

/**
 * Collection bands in effect now, for showing the fee before paying. The
 * browser picks the newest band containing the amount, like findTariff.
 */
export function currentCollectionBands(tariffs, at = new Date()) {
  const t = at.getTime();
  return (tariffs || [])
    .filter((b) => b.kind === 'collection' && new Date(b.effective_from).getTime() <= t)
    .map((b) => ({ min: Number(b.min_amount), max: Number(b.max_amount), fee: Math.round(Number(b.fee)), from: b.effective_from }))
    .sort((x, y) => x.min - y.min);
}

/** True when at least one collection band is in effect. */
export const hasCollectionTariff = (tariffs, at = new Date()) => currentCollectionBands(tariffs, at).length > 0;
