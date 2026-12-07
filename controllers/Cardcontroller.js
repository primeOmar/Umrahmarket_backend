import axios             from 'axios';
import crypto            from 'crypto';
import { supabaseAdmin } from '../config/supabase.js';
import { createBookingMessage } from './messagesController.js';
import { sendBookingReceiptEmail } from '../services/bookingReceipt.service.js';
import { getUsdKesRate, usdToKes, applySellMargin } from '../services/currency.service.js'; 
import { computeBookingAmount, deriveClientCountry } from '../services/pricing.service.js'; 
import { isPackageExpired } from '../utils/packageExpiry.js';

const KES_RATE   = Number(process.env.KES_PER_USD) || 130; // kept for fallback
const IS_SANDBOX = (process.env.PESAPAL_ENV || 'sandbox') !== 'production';
const BASE_URL   = IS_SANDBOX
  ? 'https://cybqa.pesapal.com/pesapalv3'
  : 'https://pay.pesapal.com/v3';

// ── In-memory token cache ─────────────────────────────────────────────────────
let _tokenCache = { token: null, expiresAt: 0 };

export async function getPesapalToken() {
  if (_tokenCache.token && Date.now() < _tokenCache.expiresAt) {
    return _tokenCache.token;
  }

  const key    = process.env.PESAPAL_CONSUMER_KEY;
  const secret = process.env.PESAPAL_CONSUMER_SECRET;
  if (!key || !secret) throw new Error('PESAPAL_CONSUMER_KEY or PESAPAL_CONSUMER_SECRET not set');

  const { data } = await axios.post(
    `${BASE_URL}/api/Auth/RequestToken`,
    { consumer_key: key, consumer_secret: secret },
    { headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, timeout: 10_000 }
  );

  if (!data?.token) throw new Error(`Pesapal auth failed: ${JSON.stringify(data)}`);

  // Pesapal tokens expire in 5 minutes — cache for 4 min to be safe
  _tokenCache = { token: data.token, expiresAt: Date.now() + 4 * 60_000 };
  return data.token;
}

// ── Register IPN URL once (idempotent) ───────────────────────────────────────
let _ipnId = null;

export async function getIpnId(token) {
  if (_ipnId) return _ipnId;

  const ipnUrl = process.env.PESAPAL_IPN_URL;
  if (!ipnUrl) throw new Error('PESAPAL_IPN_URL not set');

  // First check if already registered
  try {
    const { data: listRes } = await axios.get(
      `${BASE_URL}/api/URLSetup/GetIpnList`,
      { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' }, timeout: 10_000 }
    );
    const existing = listRes?.find?.(i => i.url === ipnUrl);
    if (existing?.ipn_id) { _ipnId = existing.ipn_id; return _ipnId; }
  } catch { /* fall through to register */ }

  const { data } = await axios.post(
    `${BASE_URL}/api/URLSetup/RegisterIPN`,
    { url: ipnUrl, ipn_notification_type: 'POST' },
    { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', 'Content-Type': 'application/json' }, timeout: 10_000 }
  );

  if (!data?.ipn_id) throw new Error(`IPN registration failed: ${JSON.stringify(data)}`);
  _ipnId = data.ipn_id;
  return _ipnId;
}

// ── Query a transaction status ────────────────────────────────────────────────
export async function queryTransaction(orderTrackingId, token) {
  const { data } = await axios.get(
    `${BASE_URL}/api/Transactions/GetTransactionStatus?orderTrackingId=${orderTrackingId}`,
    { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' }, timeout: 15_000 }
  );
  return data;
  // shape: { payment_status_description, amount, currency, confirmation_code, ... }
}

// ── Exactly-once processing (verify ↔ IPN race) ─────────────────────────────
// verify() (customer polling / "I've paid") and ipn() (Pesapal) can run at the
// same time for the same order. The SUCCESS transition is a conditional UPDATE,
// so exactly one caller wins it; only the winner creates the booking and sends
// the booking message + receipt. Losers return/acknowledge the winner's result.
// This does not depend on a unique index on bookings.payment_id, but if the
// index exists, a unique violation is handled by reusing the existing booking.

const BOOKING_SELECT_FULL =
  'id, status, amount_paid, confirmed_at, travelers, traveler_count, package:package_id(id, name, price, image_urls, duration, created_by, agent_name)';

/** Atomically mark a payment SUCCESS. Returns true only for the caller that made the transition. */
async function claimSuccess(paymentId, fields, { fromPendingOnly = false } = {}) {
  let q = supabaseAdmin.from('payments').update({ ...fields, status: 'SUCCESS' }).eq('id', paymentId);
  q = fromPendingOnly ? q.eq('status', 'PENDING') : q.neq('status', 'SUCCESS');
  const { data, error } = await q.select('id');
  if (error) throw error;
  return (data?.length ?? 0) > 0;
}

/** Mark a payment FAILED unless another path already confirmed it. Returns true if it was marked. */
async function markFailedUnlessSucceeded(paymentId, resultDesc, { fromPendingOnly = false } = {}) {
  let q = supabaseAdmin.from('payments').update({ status: 'FAILED', result_desc: resultDesc }).eq('id', paymentId);
  q = fromPendingOnly ? q.eq('status', 'PENDING') : q.neq('status', 'SUCCESS');
  const { data, error } = await q.select('id');
  if (error) throw error;
  return (data?.length ?? 0) > 0;
}

async function findBooking(paymentId, select) {
  const { data } = await supabaseAdmin
    .from('bookings')
    .select(select)
    .eq('payment_id', paymentId)
    .order('created_at', { ascending: true })
    .limit(1);
  return data?.[0] ?? null;
}

/** The winner inserts the booking right after claiming SUCCESS; a loser may look first. */
async function waitForBooking(paymentId, select, { attempts = 8, delayMs = 250 } = {}) {
  for (let i = 0; i < attempts; i++) {
    const booking = await findBooking(paymentId, select);
    if (booking || i === attempts - 1) return booking;
    await new Promise((r) => setTimeout(r, delayMs));
  }
  return null;
}

/** Insert the booking; on a unique violation (created concurrently) reuse the existing one. */
async function insertBookingOnce(row, select) {
  const { data, error } = await supabaseAdmin.from('bookings').insert(row).select(select).single();
  if (!error) return { booking: data, created: true, error: null };
  if (error.code === '23505') {
    const existing = await findBooking(row.payment_id, select);
    if (existing) return { booking: existing, created: false, error: null };
  }
  return { booking: null, created: false, error };
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/payments/card/initiate
// Body: { packageId, currency }
// Auth: requireAuth
// Returns: { redirectUrl, orderTrackingId }
// ─────────────────────────────────────────────────────────────────────────────
export const initiate = async (req, res) => {
  try {
    const userId     = req.user?.id;
    const { packageId, currency: rawCurrency = 'KES', travelers: rawTravelers } = req.body; // <-- added currency + travelers

    if (!userId)
      return res.status(401).json({ success: false, message: 'Unauthorised' });
    if (!packageId)
      return res.status(400).json({ success: false, message: 'packageId is required' });

    // ── Normalise + validate requested settlement currency ───────────────────
    // Card is the ONLY method that can settle in USD (Pesapal supports it).
    // Never trust an arbitrary string from the client — whitelist only.
    const currency = String(rawCurrency || 'KES').toUpperCase();
    if (!['KES', 'USD'].includes(currency)) {
      return res.status(400).json({ success: false, message: 'currency must be KES or USD' });
    }

    // Validate packageId (UUID, numeric ID, or MongoDB ObjectId)
    const isUUID     = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(packageId);
    const isObjectId = /^[0-9a-f]{24}$/i.test(packageId);
    const isNumericId = /^[0-9]+$/.test(packageId);
    if (!isUUID && !isObjectId && !isNumericId)
      return res.status(400).json({ success: false, message: 'Invalid packageId' });

    // ── Fail fast on missing Pesapal config — clearer than a mystery 500 ─────
    const missingEnv = ['PESAPAL_CONSUMER_KEY', 'PESAPAL_CONSUMER_SECRET', 'PESAPAL_IPN_URL', 'PESAPAL_CALLBACK_URL']
      .filter(k => !process.env[k]);
    if (missingEnv.length) {
      
      return res.status(500).json({ success: false, message: 'Payment provider misconfigured. Contact support.' });
    }

    // ── 1. Fetch package price from DB — NEVER trust frontend ────────────────
    const { data: pkg, error: pkgErr } = await supabaseAdmin
      .from('packages')
      .select('id, name, price, price_tiers, country_pricing, status, created_by, agent_name, available_from')
      .eq('id', packageId)
      .maybeSingle();

    if (pkgErr) {
      
      return res.status(500).json({ success: false, message: 'Failed to fetch package' });
    }
    if (!pkg)
      return res.status(404).json({ success: false, message: 'Package not found' });

    const pkgStatus = (pkg.status || '').toLowerCase();
    if (!['active', 'published', 'approved'].includes(pkgStatus))
      return res.status(404).json({ success: false, message: 'Package not available for booking' });

    if (isPackageExpired(pkg))
      return res.status(410).json({ success: false, message: 'This package is no longer available for booking.' });

    if ((pkg.price ?? 0) <= 0)
      return res.status(400).json({ success: false, message: 'Package has no valid price' });

    // ── Compute total from age-tier prices × requested traveler counts ───────
    // NEVER trust a client-sent amount — only the traveler *counts* come from
    // the request; every price comes from the package row fetched above.
    // `clientCountry` also gates the booking itself: a Tanzanian/Somali
    // pilgrim can only book if the package has pricing set for their
    // country (see computeBookingAmount → isCountryPricingAvailable) — the
    // client-side prompt in BookingFlow.jsx is UX only, this is the real check.
    const clientCountry = deriveClientCountry(req.user?.phone);
    let travelers, totalTravelers, priceUSD, priceBreakdown;
    try {
      ({ travelers, totalTravelers, totalUSD: priceUSD, breakdown: priceBreakdown } =
        computeBookingAmount(pkg, rawTravelers, clientCountry));
    } catch (calcErr) {
      return res.status(calcErr.status || 400).json({ success: false, message: calcErr.message });
    }

    // ── Get live FX rate and convert to KES ──────────────────────────────────
    // We charge at the SELLING rate (mid + margin), never the raw mid-market
    // rate — see currency.service.js. The margin is what protects the
    // business from FX movement between quote and settlement without the
    // customer ever seeing a surprise price change.
    let midRate;
    try {
      midRate = await getUsdKesRate();
      if (!midRate || isNaN(midRate) || midRate <= 0) throw new Error(`Invalid rate returned: ${midRate}`);
    } catch (fxErr) {
      
      midRate = KES_RATE; // module-level fallback, defined at top of file
    }
    const sellRate  = applySellMargin(midRate);
    const amountKes = usdToKes(priceUSD, sellRate);
    // Pesapal wants 2-decimal amounts — round the USD total the same way the
    // KES total is already rounded above, so what we submit is exactly what
    // we later compare the settled amount against. No FX margin applies to a
    // USD order — the customer is already paying the USD list price with no
    // conversion involved.
    const amountUsd = Math.round(priceUSD * 100) / 100;
    // What we actually submit to Pesapal for THIS order, based on the
    // client's chosen settlement currency.
    const submitAmount   = currency === 'USD' ? amountUsd : amountKes;
    const submitCurrency = currency; // 'USD' | 'KES'

    // ── Check if user already has a confirmed booking for this package ──
    const { data: existingBooking, error: bookingErr } = await supabaseAdmin
      .from('bookings')
      .select('id, status')
      .eq('user_id', userId)
      .eq('package_id', packageId)
      .eq('status', 'confirmed')
      .maybeSingle();

    if (bookingErr) {
      
      return res.status(500).json({ success: false, message: 'Failed to verify booking status' });
    }

    if (existingBooking) {
      return res.status(400).json({ success: false, message: 'You have already booked this package. You cannot book the same package twice.' });
    }

    // ── Require passport verification for EVERY traveler on this booking ────
    // A booking with N travelers has N passport_verifications rows — one per
    // traveler_index — so this must NOT be a .maybeSingle() lookup on just
    // (user_id, package_id). Doing that threw "JSON object requested,
    // multiple (or no) rows returned" for any 2+-traveler booking, which was
    // the exact 500 seen in production. Instead, fetch every traveler's row
    // and confirm each one individually passed verification.
    const travelerIndices = Array.from({ length: totalTravelers }, (_, i) => i);
    const { data: passportRows, error: passportErr } = await supabaseAdmin
      .from('passport_verifications')
      .select('traveler_index, verification_status, verified')
      .eq('user_id', userId)
      .eq('package_id', packageId)
      .in('traveler_index', travelerIndices);

    if (passportErr) {
      
      return res.status(500).json({ success: false, message: 'Failed to verify passport status' });
    }

    const verifiedByIndex = new Map(
      (passportRows || []).map(r => [
        r.traveler_index,
        r.verification_status === 'verified' || r.verification_status === 'manual_review' || r.verified === true,
      ])
    );
    const allVerified = travelerIndices.every(i => verifiedByIndex.get(i) === true);

    if (!allVerified) {
      return res.status(403).json({
        success: false,
        code:    'PASSPORT_NOT_VERIFIED',
        message: 'Please complete passport verification for every traveler on this booking before paying.',
      });
    }

    // ── 2. Idempotency — resume pending within 10 min ────────────────────────
    const tenMinAgo = new Date(Date.now() - 10 * 60_000).toISOString();
    const { data: existing } = await supabaseAdmin
      .from('payments')
      .select('id, pesapal_order_tracking_id, pesapal_redirect_url, travelers, currency')
      .eq('user_id', userId)
      .eq('package_id', packageId)
      .eq('method', 'CARD')
      .eq('status', 'PENDING')
      .eq('currency', currency) // don't resume a KES order once the user has switched to USD (or vice-versa)
      .gte('created_at', tenMinAgo)
      .not('pesapal_redirect_url', 'is', null)
      .maybeSingle();

    // Only resume the pending order if the traveler selection hasn't changed
    // since it was created — otherwise a user who went back and added more
    // people would silently be resumed into paying the OLD, smaller amount.
    const sameTravelers = existing?.travelers &&
      JSON.stringify(existing.travelers) === JSON.stringify(travelers);

    if (existing?.pesapal_redirect_url && sameTravelers) {
      return res.json({
        success:         true,
        redirectUrl:     existing.pesapal_redirect_url,
        orderTrackingId: existing.pesapal_order_tracking_id,
        resumed:         true,
      });
    }

    // ── 3. Get Pesapal auth token ─────────────────────────────────────────────
    let token;
    try {
      token = await getPesapalToken();
    } catch (authErr) {
      
      return res.status(502).json({ success: false, message: `Pesapal auth failed: ${authErr.message}` });
    }

    // ── 4. Register IPN ───────────────────────────────────────────────────────
    let ipnId;
    try {
      ipnId = await getIpnId(token);
    } catch (ipnErr) {
      
      return res.status(502).json({ success: false, message: 'Payment setup failed. Please try again.' });
    }

    // ── 5. Generate unique merchant order reference ───────────────────────────
    const merchantRef = `UMR-${userId.slice(-6).toUpperCase()}-${Date.now()}`;
    const _callbackBase = process.env.PESAPAL_CALLBACK_URL;
    if (!_callbackBase) throw new Error('PESAPAL_CALLBACK_URL not set');

    const callbackUrl = `${_callbackBase}/${packageId}`;

    // ── 6. Submit order to Pesapal ────────────────────────────────────────────
    const orderPayload = {
      id:                    merchantRef,
      currency:              submitCurrency, // 'KES' or 'USD' — whatever the client chose
      amount:                submitAmount,   // matching amount for that currency
      description:           `Umrah Package: ${(pkg.name || '').slice(0, 90)} (${totalTravelers} traveler${totalTravelers === 1 ? '' : 's'})`,
      callback_url:          callbackUrl,
      notification_id:       ipnId,
      billing_address: {
        email_address: req.user?.email || '',
        first_name:    req.user?.firstName || 'Customer',
        last_name:     req.user?.lastName  || '',
      },
    };

    let orderRes;
    try {
      const { data } = await axios.post(
        `${BASE_URL}/api/Transactions/SubmitOrderRequest`,
        orderPayload,
        {
          headers: {
            Authorization:  `Bearer ${token}`,
            Accept:         'application/json',
            'Content-Type': 'application/json',
          },
          timeout: 15_000,
        }
      );
      orderRes = data;
    } catch (orderErr) {
      const detail = orderErr.response?.data ? JSON.stringify(orderErr.response.data) : orderErr.message;
      
      return res.status(502).json({ success: false, message: `Payment initiation failed: ${detail}` });
    }

    if (!orderRes?.redirect_url || !orderRes?.order_tracking_id) {
      
      return res.status(502).json({ success: false, message: 'Invalid response from payment provider' });
    }

    // ── 7. Save pending payment record ────────────────────────────────────────
    const { error: insertErr } = await supabaseAdmin
      .from('payments')
      .insert({
        user_id:                    userId,
        package_id:                 packageId,
        method:                     'CARD',
        status:                     'PENDING',
        amount_kes:                 amountKes,
        amount_usd:                 amountUsd,
        fx_rate_used:               sellRate,        
        currency:                   currency,        
        travelers:                  travelers,       
        traveler_count:             totalTravelers,  
        phone:                      req.user?.phone || 'N/A',
        pesapal_merchant_ref:       merchantRef,
        pesapal_order_tracking_id:  orderRes.order_tracking_id,
        pesapal_redirect_url:       orderRes.redirect_url,
      });

    if (insertErr) {
      
      return res.status(500).json({ success: false, message: 'Payment initiated but could not be recorded. Contact support.' });
    }

    
    return res.json({
      success:         true,
      redirectUrl:     orderRes.redirect_url,
      orderTrackingId: orderRes.order_tracking_id,
    });

  } catch (err) {
    
    return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/payments/card/verify
// Called by frontend after Pesapal redirects back to callback URL.
// Body: { orderTrackingId, packageId }
// Auth: requireAuth
// ─────────────────────────────────────────────────────────────────────────────
export const verify = async (req, res) => {
  try {
    const userId = req.user?.id;
    const { orderTrackingId, packageId } = req.body;

    if (!userId)
      return res.status(401).json({ success: false, message: 'Unauthorised' });
    if (!orderTrackingId || !packageId)
      return res.status(400).json({ success: false, message: 'orderTrackingId and packageId are required' });

    // Basic format guard — Pesapal tracking IDs are UUIDs
    if (!/^[a-zA-Z0-9-]{10,60}$/.test(orderTrackingId))
      return res.status(400).json({ success: false, message: 'Invalid orderTrackingId' });

    // ── 1. Find payment record — scoped to this user (IDOR prevention) ───────
    const { data: payment, error: payErr } = await supabaseAdmin
      .from('payments')
      .select('id, user_id, package_id, amount_kes, amount_usd, currency, status, pesapal_merchant_ref, travelers, traveler_count')
      .eq('pesapal_order_tracking_id', orderTrackingId)
      .eq('user_id', userId)
      .eq('package_id', packageId)
      .maybeSingle();

    if (payErr || !payment)
      return res.status(404).json({ success: false, message: 'Payment record not found. Contact support.' });

    // Double-submit protection
    if (payment.status === 'SUCCESS') {
      // The request that confirmed this payment may still be inserting its
      // booking: give it a moment before treating the booking as missing.
      let booking = await waitForBooking(payment.id, BOOKING_SELECT_FULL, { attempts: 4 });

      if (!booking) {
        const { booking: restoredBooking, created, error: restoreErr } = await insertBookingOnce({
          user_id:        payment.user_id,
          package_id:     payment.package_id,
          payment_id:     payment.id,
          payment_method: 'CARD',
          amount_paid:    payment.currency === 'USD' ? payment.amount_usd : payment.amount_kes,
          currency:       payment.currency || 'KES',
          travelers:      payment.travelers ?? null,
          traveler_count: payment.traveler_count ?? null,
          status:         'confirmed',
          confirmed_at:   new Date().toISOString(),
        }, BOOKING_SELECT_FULL);

        if (restoreErr) {

        } else {
          booking = restoredBooking;


          // ─────────────────────────────────────────────────────────────
          // SEND AUTOMATED MESSAGE TO CLIENT AND AGENT
          // ─────────────────────────────────────────────────────────────
          if (created && booking?.id) {
            try {
              const pkgName = booking.package?.name || 'Your booked package';
              const agentId = booking.package?.created_by || null;
              const agentName = booking.package?.agent_name || 'Travel Agency';

              await createBookingMessage(
                booking.id,      // bookingId
                payment.user_id, // clientId
                agentId,         // agentId
                pkgName,         // packageName
                agentName        // agentName
              );
              
            } catch (msgErr) {
              
              // Don't fail the response if messaging fails
            }
          }
        }
      }

      if (booking?.id) {
        try {
          const receiptResult = await sendBookingReceiptEmail({ paymentId: payment.id, bookingId: booking.id });
          if (!receiptResult?.success) {
            console.error('[Cardcontroller] receipt email not sent (already-processed branch)', {
              paymentId: payment.id,
              bookingId: booking.id,
              reason: receiptResult?.reason || 'unknown',
            });
          }
        } catch (mailErr) {
          console.error('[Cardcontroller] receipt email threw (already-processed branch)', {
            paymentId: payment.id,
            bookingId: booking.id,
            error: mailErr.message,
          });
        }
      }

      return res.json({ success: true, alreadyProcessed: true, booking });
    }

    // NOTE: we deliberately do NOT short-circuit on payment.status === 'FAILED'
    // here. Pesapal's transaction status can be transiently non-COMPLETED
    // right after redirect (e.g. still settling), and a premature verify call
    // used to lock this payment as FAILED forever — even if Pesapal later
    // confirms COMPLETED. Pesapal is the source of truth, not our cache, so
    // every verify call re-queries it below and only trusts a definitive
    // result. If it's still not COMPLETED, we simply report PENDING again
    // rather than a hard, unrecoverable failure.

    // ── 2. Query Pesapal server-to-server ─────────────────────────────────────
    let token, txStatus;
    try {
      token    = await getPesapalToken();
      txStatus = await queryTransaction(orderTrackingId, token);
    } catch (queryErr) {
      
      return res.status(502).json({ success: false, message: 'Could not verify payment. Contact support if charged.' });
    }

    const statusDesc = (txStatus?.payment_status_description || '').toUpperCase();

    // ── 3. Security checks ────────────────────────────────────────────────────

    // If another request confirmed this payment while we were asking Pesapal,
    // its result stands: return its booking instead of failing/duplicating.
    const alreadyConfirmed = async () => res.json({
      success: true,
      status: 'SUCCESS',
      alreadyProcessed: true,
      booking: await waitForBooking(payment.id, BOOKING_SELECT_FULL),
    });

    // 3a. Must be COMPLETED
    if (statusDesc !== 'COMPLETED') {
      if (['FAILED', 'INVALID', 'REVERSED'].includes(statusDesc)) {
        const marked = await markFailedUnlessSucceeded(payment.id, `Pesapal: ${statusDesc}`);
        if (!marked) return alreadyConfirmed();
        return res.status(400).json({ success: false, message: `Payment ${statusDesc.toLowerCase()}. Please try again.` });
      }
      // PENDING — tell FE to poll
      return res.json({ success: true, status: 'PENDING' });
    }

    // 3b. Currency must match whatever we actually submitted the order in
    const expectedCurrency = payment.currency || 'KES';
    if (txStatus.currency && txStatus.currency !== expectedCurrency) {

      const marked = await markFailedUnlessSucceeded(payment.id, 'Currency mismatch');
      if (!marked) return alreadyConfirmed();
      return res.status(400).json({ success: false, message: 'Currency mismatch. Contact support.' });
    }

    // 3c. Amount must match the amount for THAT currency
    // (1 KES tolerance for KES orders, 0.02 USD tolerance for USD orders —
    // covers Pesapal's own rounding on the settled amount)
    const expectedAmount = expectedCurrency === 'USD' ? payment.amount_usd : payment.amount_kes;
    const tolerance       = expectedCurrency === 'USD' ? 0.02 : 1;
    const paidAmount = Number(txStatus.amount);
    if (!isNaN(paidAmount) && Math.abs(paidAmount - expectedAmount) > tolerance) {

      const marked = await markFailedUnlessSucceeded(payment.id, 'Amount mismatch');
      if (!marked) return alreadyConfirmed();
      return res.status(400).json({ success: false, message: 'Amount mismatch. Contact support.' });
    }

    const confirmationCode = txStatus.confirmation_code || txStatus.payment_account || '';

    // ── 4. Mark payment SUCCESS — exactly once ────────────────────────────────
    // FAILED → SUCCESS is still allowed (Pesapal is the source of truth, see
    // the note above); only an already-SUCCESS row is left alone.
    const won = await claimSuccess(payment.id, {
      result_desc: `Pesapal: ${statusDesc}`,
      result_code: confirmationCode,
      paid_at:     new Date().toISOString(),
    });
    if (!won) return alreadyConfirmed();

    // ── 5. Create booking ─────────────────────────────────────────────────────
    const { booking, error: bookErr } = await insertBookingOnce({
      user_id:        payment.user_id,
      package_id:     payment.package_id,
      payment_id:     payment.id,
      payment_method: 'CARD',
      amount_paid:    isNaN(paidAmount) ? expectedAmount : paidAmount,
      currency:       expectedCurrency,
      travelers:      payment.travelers ?? null,
      traveler_count: payment.traveler_count ?? null,
      status:         'confirmed',
      confirmed_at:   new Date().toISOString(),
    }, BOOKING_SELECT_FULL);

    if (bookErr) {
      
      return res.json({ success: true, booking: null, warning: 'Payment confirmed but booking creation failed. Contact support.' });
    }

    

    // ─────────────────────────────────────────────────────────────────────────
    // SEND AUTOMATED MESSAGE TO CLIENT AND AGENT
    // ─────────────────────────────────────────────────────────────────────────
    try {
      const pkgName = booking.package?.name || 'Your booked package';
      const agentId = booking.package?.created_by || null;
      const agentName = booking.package?.agent_name || 'Travel Agency';

      await createBookingMessage(
        booking.id,      // bookingId
        payment.user_id, // clientId
        agentId,         // agentId
        pkgName,         // packageName
        agentName        // agentName
      );
      
    } catch (msgErr) {
      
      // Don't fail the response if messaging fails
    }

    try {
      const receiptResult = await sendBookingReceiptEmail({ paymentId: payment.id, bookingId: booking.id });
      if (!receiptResult?.success) {
        console.error('[Cardcontroller] receipt email not sent', {
          paymentId: payment.id,
          bookingId: booking.id,
          reason: receiptResult?.reason || 'unknown',
        });
      }
    } catch (mailErr) {
      console.error('[Cardcontroller] receipt email threw', {
        paymentId: payment.id,
        bookingId: booking.id,
        error: mailErr.message,
      });
    }

    return res.json({ success: true, status: 'SUCCESS', booking });

  } catch (err) {
    
    return res.status(500).json({ success: false, message: 'Server error during payment verification.' });
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/payments/card/ipn
// Pesapal Instant Payment Notification — PUBLIC, no JWT.
// Verified by querying Pesapal server-to-server (Pesapal sends no secret hash).
// This is the BACKUP path — verify() is the primary path.
// ─────────────────────────────────────────────────────────────────────────────
export const ipn = async (req, res) => {
  try {
    const { orderTrackingId, orderMerchantReference } = req.body;

    if (!orderTrackingId) {
      
      return res.status(200).json({ orderNotificationType: 'IPNCHANGE', orderTrackingId: '', orderMerchantReference: '', status: '200' });
    }

    

    const { data: payment } = await supabaseAdmin
      .from('payments')
      .select('id, user_id, package_id, amount_kes, amount_usd, currency, status, travelers, traveler_count')
      .eq('pesapal_order_tracking_id', orderTrackingId)
      .maybeSingle();

    // Pesapal only lets us register one IPN URL, so Lipa Mdogo Mdogo savings
    // deposits arrive here too. Anything that isn't a booking payment is
    // handed to the savings handler (imported lazily to avoid a cycle).
    if (!payment) {
      try {
        const { handleSavingsPesapalIpn } = await import('./savings.controller.js');
        await handleSavingsPesapalIpn(orderTrackingId);
      } catch (savErr) {
        console.error('[Cardcontroller] savings IPN handling failed', { orderTrackingId, error: savErr.message });
      }
      return res.status(200).json({ orderNotificationType: 'IPNCHANGE', orderTrackingId, orderMerchantReference, status: '200' });
    }

    if (payment.status !== 'PENDING') {
      return res.status(200).json({ orderNotificationType: 'IPNCHANGE', orderTrackingId, orderMerchantReference, status: '200' });
    }

    let token, txStatus;
    try {
      token    = await getPesapalToken();
      txStatus = await queryTransaction(orderTrackingId, token);
    } catch (qErr) {
      
      return res.status(200).json({ orderNotificationType: 'IPNCHANGE', orderTrackingId, orderMerchantReference, status: '200' });
    }

    const statusDesc = (txStatus?.payment_status_description || '').toUpperCase();

    const ack = () => res.status(200).json({ orderNotificationType: 'IPNCHANGE', orderTrackingId, orderMerchantReference, status: '200' });

    if (statusDesc !== 'COMPLETED') {
      if (['FAILED', 'INVALID', 'REVERSED'].includes(statusDesc)) {
        await markFailedUnlessSucceeded(payment.id, `IPN: ${statusDesc}`, { fromPendingOnly: true });
      }
      return ack();
    }

    const ipnCurrency = payment.currency || 'KES';
    const ipnExpectedAmount = ipnCurrency === 'USD' ? payment.amount_usd : payment.amount_kes;
    const ipnTolerance      = ipnCurrency === 'USD' ? 0.02 : 1;
    const paidAmount = Number(txStatus.amount);
    if (!isNaN(paidAmount) && Math.abs(paidAmount - ipnExpectedAmount) > ipnTolerance) {

      await markFailedUnlessSucceeded(payment.id, 'IPN amount mismatch', { fromPendingOnly: true });
      return ack();
    }

    // Exactly once: if verify() (or another IPN) already confirmed this
    // payment while we were querying Pesapal, it owns the booking + notifications.
    const won = await claimSuccess(payment.id, {
      result_desc: 'IPN: COMPLETED',
      paid_at:     new Date().toISOString(),
    }, { fromPendingOnly: true });
    if (!won) return ack();

    const { booking, error: bookErr } = await insertBookingOnce({
      user_id:        payment.user_id,
      package_id:     payment.package_id,
      payment_id:     payment.id,
      payment_method: 'CARD',
      amount_paid:    isNaN(paidAmount) ? ipnExpectedAmount : paidAmount,
      currency:       ipnCurrency,
      travelers:      payment.travelers ?? null,
      traveler_count: payment.traveler_count ?? null,
      status:         'confirmed',
      confirmed_at:   new Date().toISOString(),
    }, 'id, package:package_id(id, name, created_by, agent_name)');

    if (bookErr) {
      
    } else {
      

      // ─────────────────────────────────────────────────────────────────────────
      // SEND AUTOMATED MESSAGE TO CLIENT AND AGENT (IPN path)
      // ─────────────────────────────────────────────────────────────────────────
      try {
        const pkgName = booking.package?.name || 'Your booked package';
        const agentId = booking.package?.created_by || null;
        const agentName = booking.package?.agent_name || 'Travel Agency';

        await createBookingMessage(
          booking.id,
          payment.user_id,
          agentId,
          pkgName,
          agentName
        );
        
      } catch (msgErr) {
        
      }

      try {
        await sendBookingReceiptEmail({ paymentId: payment.id, bookingId: booking.id });
      } catch (mailErr) {
        
      }
    }

    return res.status(200).json({ orderNotificationType: 'IPNCHANGE', orderTrackingId, orderMerchantReference, status: '200' });

  } catch (err) {
    
    return res.status(200).json({ orderNotificationType: 'IPNCHANGE', orderTrackingId: '', orderMerchantReference: '', status: '200' });
  }
};