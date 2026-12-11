// services/payments/bookingCheckout.js
// Booking pre-checks + server-side pricing for NEW payment providers (Paystack,
// Safaricom new model). This mirrors, rule for rule, what PesaPal's
// Cardcontroller.initiate does. It is a copy on purpose: the frozen PesaPal
// controller is not refactored (PAYMENTS_MASTER_PLAN.md §0 rule 4).
//
// Throws CheckoutError { status, message, code? } on any refusal.
import { supabaseAdmin } from '../../config/supabase.js';
import { getUsdKesRate, usdToKes, applySellMargin } from '../currency.service.js';
import { computeBookingAmount, deriveClientCountry } from '../pricing.service.js';
import { isPackageExpired } from '../../utils/packageExpiry.js';

export class CheckoutError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const OBJECT_ID_RE = /^[0-9a-f]{24}$/i;
const NUMERIC_RE = /^[0-9]+$/;

export function isValidPackageId(id) {
  return typeof id === 'string' && (UUID_RE.test(id) || OBJECT_ID_RE.test(id) || NUMERIC_RE.test(id));
}

/**
 * @returns {{ pkg, travelers, totalTravelers, priceUSD, sellRate, amountKes, amountUsd, currency }}
 */
export async function prepareBookingCheckout({ user, packageId, currency: rawCurrency = 'KES', travelers: rawTravelers, allowedCurrencies = ['KES', 'USD'], skipPassportCheck = false }) {
  const userId = user?.id;
  if (!userId) throw new CheckoutError(401, 'Unauthorised');
  if (!packageId) throw new CheckoutError(400, 'packageId is required');

  const currency = String(rawCurrency || 'KES').toUpperCase();
  if (!allowedCurrencies.includes(currency)) {
    throw new CheckoutError(400, `currency must be ${allowedCurrencies.join(' or ')}`);
  }
  if (!isValidPackageId(packageId)) throw new CheckoutError(400, 'Invalid packageId');

  const { data: pkg, error: pkgErr } = await supabaseAdmin
    .from('packages')
    .select('id, name, price, price_tiers, country_pricing, status, created_by, agent_name, available_from')
    .eq('id', packageId)
    .maybeSingle();
  if (pkgErr) throw new CheckoutError(500, 'Failed to fetch package');
  if (!pkg) throw new CheckoutError(404, 'Package not found');
  if (!['active', 'published', 'approved'].includes((pkg.status || '').toLowerCase())) {
    throw new CheckoutError(404, 'Package not available for booking');
  }
  if (isPackageExpired(pkg)) throw new CheckoutError(410, 'This package is no longer available for booking.');
  if ((pkg.price ?? 0) <= 0) throw new CheckoutError(400, 'Package has no valid price');

  let travelers, totalTravelers, priceUSD;
  try {
    ({ travelers, totalTravelers, totalUSD: priceUSD } =
      computeBookingAmount(pkg, rawTravelers, deriveClientCountry(user?.phone)));
  } catch (calcErr) {
    throw new CheckoutError(calcErr.status || 400, calcErr.message);
  }

  let midRate;
  try {
    midRate = await getUsdKesRate();
    if (!midRate || Number.isNaN(midRate) || midRate <= 0) throw new Error('invalid rate');
  } catch {
    midRate = Number(process.env.KES_PER_USD) || 130;
  }
  const sellRate = applySellMargin(midRate);
  const amountKes = usdToKes(priceUSD, sellRate);
  const amountUsd = Math.round(priceUSD * 100) / 100;

  const { data: existingBooking, error: bookingErr } = await supabaseAdmin
    .from('bookings')
    .select('id, status')
    .eq('user_id', userId)
    .eq('package_id', packageId)
    .eq('status', 'confirmed')
    .maybeSingle();
  if (bookingErr) throw new CheckoutError(500, 'Failed to verify booking status');
  if (existingBooking) {
    throw new CheckoutError(400, 'You have already booked this package. You cannot book the same package twice.');
  }

  // Deposit-plan transfers move money already held to a new package; passports
  // for that package are collected before the trip, not before the transfer.
  if (skipPassportCheck) return { pkg, travelers, totalTravelers, priceUSD, sellRate, amountKes, amountUsd, currency };

  const travelerIndices = Array.from({ length: totalTravelers }, (_, i) => i);
  const { data: passportRows, error: passportErr } = await supabaseAdmin
    .from('passport_verifications')
    .select('traveler_index, verification_status, verified')
    .eq('user_id', userId)
    .eq('package_id', packageId)
    .in('traveler_index', travelerIndices);
  if (passportErr) throw new CheckoutError(500, 'Failed to verify passport status');
  const ok = new Map((passportRows || []).map((r) => [
    r.traveler_index,
    r.verification_status === 'verified' || r.verification_status === 'manual_review' || r.verified === true,
  ]));
  if (!travelerIndices.every((i) => ok.get(i) === true)) {
    throw new CheckoutError(403, 'Please complete passport verification for every traveler on this booking before paying.', 'PASSPORT_NOT_VERIFIED');
  }

  return { pkg, travelers, totalTravelers, priceUSD, sellRate, amountKes, amountUsd, currency };
}
