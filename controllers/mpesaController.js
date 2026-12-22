// controllers/mpesaController.js
import { supabaseAdmin } from '../config/supabase.js';
import { stkPush, stkQuery } from '../services/Mpesaservice.js';
import { createBookingMessage } from './messagesController.js';
import { sendBookingReceiptEmail } from '../services/bookingReceipt.service.js';
import { getUsdKesRate, usdToKes, applySellMargin } from '../services/currency.service.js'; // <-- NEW
import { computeBookingAmount, deriveClientCountry } from '../services/pricing.service.js'; // <-- travelers → total price
import { isPackageExpired } from '../utils/packageExpiry.js';
import { classifyStkResult, whenConfirmed } from '../services/mpesaConfirmation.service.js';
import logger from '../config/logger.js';

const KES_RATE       = Number(process.env.KES_PER_USD) || 130; // fallback if live rate + service fallback both fail
const MPESA_PHONE_RE = /^254[17]\d{8}$/;
function maskPhone(p) { return p ? `${p.slice(0, 6)}****${p.slice(-2)}` : '?'; }

// ── POST /api/payments/mpesa/initiate ────────────────────────────────────────
export const initiate = async (req, res) => {
  try {
    const userId    = req.user?.id;
    const { packageId, phone, currency: rawCurrency = 'KES', travelers: rawTravelers } = req.body; // <-- added currency + travelers

    if (!userId)
      return res.status(401).json({ success: false, message: 'Unauthorised' });

    if (!packageId || !phone)
      return res.status(400).json({ success: false, message: 'packageId and phone are required' });

    // ── M-Pesa/Daraja only ever settles in KES — never trust the client ──────
    // The frontend already hides M-Pesa when USD is selected, but the
    // frontend can be bypassed, so this is the real gate. USD bookings must
    // go through the card (Pesapal) flow instead.
    const currency = String(rawCurrency || 'KES').toUpperCase();
    if (currency === 'USD') {
      return res.status(400).json({
        success: false,
        code:    'MPESA_USD_UNSUPPORTED',
        message: 'M-Pesa only supports payment in KES. Please pay by card to use USD.',
      });
    }
    if (currency !== 'KES') {
      return res.status(400).json({ success: false, message: 'currency must be KES for M-Pesa' });
    }

    const isUUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(packageId);
    const isNumericId = /^[0-9]+$/.test(packageId);
    if (!isUUID && !isNumericId)
      return res.status(400).json({ success: false, message: 'Invalid packageId' });

    if (!MPESA_PHONE_RE.test(phone))
      return res.status(400).json({ success: false, message: 'Invalid Safaricom number (must start 2547... or 2541...)' });

    // ── Fail fast on missing M-Pesa config — clearer than a mystery 500 ──────
    const missingEnv = ['MPESA_CONSUMER_KEY', 'MPESA_CONSUMER_SECRET', 'MPESA_SHORTCODE', 'MPESA_PASSKEY', 'MPESA_CALLBACK_URL']
      .filter(k => !process.env[k]);
    if (missingEnv.length) {
      
      return res.status(500).json({ success: false, message: 'Payment provider misconfigured. Contact support.' });
    }

    // ── Fetch package from Supabase — NEVER trust FE price ──────────────
    const { data: pkg, error: pkgErr } = await supabaseAdmin
      .from('packages')
      .select('id, name, price, price_tiers, country_pricing, status, created_by, agent_name, available_from')
      .eq('id', packageId)
      .maybeSingle();

    if (pkgErr) {
      
      return res.status(500).json({ success: false, message: 'Failed to fetch package details' });
    }
    if (!pkg) {
      return res.status(404).json({ success: false, message: 'Package not found' });
    }

    const pkgStatus = (pkg.status || '').toLowerCase();
    if (!['active', 'published', 'approved', 'available'].includes(pkgStatus)) {
      return res.status(400).json({ success: false, message: `Package is not available for booking (status: ${pkg.status})` });
    }

    if (isPackageExpired(pkg)) {
      return res.status(410).json({ success: false, message: 'This package is no longer available for booking.' });
    }

    if ((pkg.price ?? 0) <= 0)
      return res.status(400).json({ success: false, message: 'Package has no valid price' });

    // ── Compute total from age-tier prices × requested traveler counts ───────
    // NEVER trust a client-sent amount — only the traveler *counts* come from
    // the request; every price comes from the package row fetched above.
    // `clientCountry` is derived from the account's own phone on file (NOT
    // the M-Pesa payment `phone` above, which is always a KE Safaricom
    // number regardless of the pilgrim's actual nationality) and gates the
    // booking itself for Tanzanian/Somali pilgrims — see computeBookingAmount.
    const clientCountry = deriveClientCountry(req.user?.phone);
    let travelers, totalTravelers, priceUSD;
    try {
      ({ travelers, totalTravelers, totalUSD: priceUSD } = computeBookingAmount(pkg, rawTravelers, clientCountry));
    } catch (calcErr) {
      return res.status(calcErr.status || 400).json({ success: false, message: calcErr.message });
    }

    // ── Get live FX rate and convert to KES ──────────────────────────────
    // Charge at the SELLING rate (mid + margin), same as the card flow — see
    // currency.service.js. Keeps the two payment methods priced identically
    // for the same package and protects against FX movement/staleness.
    let midRate;
    try {
      midRate = await getUsdKesRate();
      if (!midRate || isNaN(midRate) || midRate <= 0) throw new Error(`Invalid rate returned: ${midRate}`);
    } catch (fxErr) {
      
      midRate = KES_RATE; // module-level fallback, defined at top of file
    }
    const rate      = applySellMargin(midRate); // kept as `rate` — used below and stored as fx_rate_used
    const amountKes = usdToKes(priceUSD, rate);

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

    // ── Idempotency — resume PENDING payment within last 5 min ──────────
    const fiveMinAgo = new Date(Date.now() - 5 * 60_000).toISOString();
    const { data: existing } = await supabaseAdmin
      .from('payments')
      .select('checkout_request_id, travelers')
      .eq('user_id', userId)
      .eq('package_id', packageId)
      .eq('status', 'PENDING')
      .gte('created_at', fiveMinAgo)
      .maybeSingle();

    // Only resume if the traveler selection hasn't changed since the pending
    // STK push was sent — otherwise a bigger party would silently resume the
    // smaller, stale amount instead of triggering a fresh push.
    const sameTravelers = existing?.travelers &&
      JSON.stringify(existing.travelers) === JSON.stringify(travelers);

    if (existing?.checkout_request_id && sameTravelers) {
      return res.json({ success: true, checkoutRequestId: existing.checkout_request_id, resumed: true });
    }

    // ── Fire STK push ────────────────────────────────────────────────────
    let darajaRes;
    try {
      darajaRes = await stkPush({
        phone,
        amount:      amountKes, // <-- use converted KES amount
        accountRef:  `PKG-${packageId.slice(-6).toUpperCase()}`,
        description: `Umrah Package (${totalTravelers} traveler${totalTravelers === 1 ? '' : 's'})`,
      });
    } catch (darajaErr) {
      
      return res.status(502).json({ success: false, message: `M-Pesa error: ${darajaErr.message}` });
    }

    const checkoutRequestId = darajaRes.CheckoutRequestID ?? darajaRes.checkoutRequestId;
    const merchantRequestId = darajaRes.MerchantRequestID ?? darajaRes.merchantRequestId;

    if (!checkoutRequestId) {
      
      return res.status(502).json({ success: false, message: 'Invalid M-Pesa response — please try again.' });
    }

    // ── Persist pending payment in Supabase ─────────────────────────────
    const { error: insertErr } = await supabaseAdmin
      .from('payments')
      .insert({
        user_id:             userId,
        package_id:          packageId,
        method:              'MPESA',
        status:              'PENDING',
        amount_kes:          amountKes,
        amount_usd:          priceUSD,      // <-- store USD price for reference (already totalled for all travelers)
        fx_rate_used:        rate,          // <-- store the rate used
        currency:            currency,      // <-- user's selected display currency
        travelers:           travelers,     // <-- { adult, child, minor_child, infant } counts
        traveler_count:      totalTravelers,
        phone,
        merchant_request_id: merchantRequestId ?? null,
        checkout_request_id: checkoutRequestId,
      });

    if (insertErr) {
      
      return res.status(500).json({
        success: false,
        message: 'Payment prompt sent but could not be recorded. Contact support if you are charged.',
      });
    }

    
    return res.json({ success: true, checkoutRequestId });

  } catch (err) {
    
    return res.status(500).json({ success: false, message: 'Payment initiation failed. Please try again.' });
  }
};

// ── POST /api/payments/mpesa/callback ────────────────────────────────────────
const SAFARICOM_IPS = new Set([
  '196.201.214.200', '196.201.214.206', '196.201.213.114', '196.201.214.207',
  '196.201.214.208', '196.201.213.44',  '196.201.212.127', '196.201.212.138',
  '196.201.212.129', '196.201.212.136', '196.201.212.74',  '196.201.212.69',
]);

export const callback = async (req, res) => {
  const ip = (req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '')
    .split(',')[0].trim();

  const isSandbox = (process.env.MPESA_ENV || 'sandbox').toLowerCase() !== 'production';
  if (!isSandbox && !SAFARICOM_IPS.has(ip)) {
    
    return res.json({ ResultCode: 0, ResultDesc: 'Accepted' });
  }

  try {
    const body = req.body?.Body?.stkCallback;
    if (!body) {
      
      return res.json({ ResultCode: 0, ResultDesc: 'Accepted' });
    }

    const { CheckoutRequestID, CallbackMetadata } = body;

    // .eq(), never .or(): this value is attacker-controlled.
    if (typeof CheckoutRequestID !== 'string' || !/^[a-zA-Z0-9_-]{5,80}$/.test(CheckoutRequestID)) {
      return res.json({ ResultCode: 0, ResultDesc: 'Accepted' });
    }

    const { data: payment, error: payErr } = await supabaseAdmin
      .from('payments')
      .select('id, user_id, package_id, amount_kes, status, mpesa_ref, travelers, traveler_count')
      .eq('checkout_request_id', CheckoutRequestID)
      .maybeSingle();

    // A SUCCESS without a receipt was settled by the reconcile job; the
    // callback may still supply the receipt number.
    const actionable = payment && (
      payment.status === 'PENDING' ||
      payment.status === 'FAILED' ||
      (payment.status === 'SUCCESS' && !payment.mpesa_ref)
    );

    if (!payErr && actionable) {
      const items = Array.isArray(CallbackMetadata?.Item) ? CallbackMetadata.Item : [];
      const receipt = items.find((i) => i?.Name === 'MpesaReceiptNumber')?.Value;

      await whenConfirmed(CheckoutRequestID, receipt ? String(receipt) : '',
        (outcome, ref) => settleMpesaPayment(payment, outcome, ref));
    }

    return res.json({ ResultCode: 0, ResultDesc: 'Accepted' });

  } catch (err) {
    logger.error('[mpesa] callback failed', { error: err.message });
    return res.json({ ResultCode: 0, ResultDesc: 'Accepted' });
  }
};

// Applies a result already confirmed by Safaricom. Safe to call repeatedly:
// only the call that changes the status creates the booking.
export async function settleMpesaPayment(payment, outcome, mpesaRef = '') {
  if (outcome.state === 'failed') {
    const { error } = await supabaseAdmin
      .from('payments')
      .update({ status: 'FAILED', result_code: outcome.code, result_desc: outcome.desc })
      .eq('id', payment.id)
      .eq('status', 'PENDING');
    if (error) throw new Error(error.message);
    return;
  }
  if (outcome.state !== 'success') return;

  const { data: changed, error } = await supabaseAdmin
    .from('payments')
    .update({
      status:      'SUCCESS',
      result_code: '0',
      result_desc: outcome.desc,
      paid_at:     new Date().toISOString(),
      ...(mpesaRef && { mpesa_ref: mpesaRef }),
    })
    .eq('id', payment.id)
    .in('status', ['PENDING', 'FAILED'])
    .select('id');
  if (error) throw new Error(error.message);

  if (!changed?.length) {
    if (mpesaRef && !payment.mpesa_ref) {
      await supabaseAdmin.from('payments')
        .update({ mpesa_ref: mpesaRef })
        .eq('id', payment.id).eq('status', 'SUCCESS').is('mpesa_ref', null);
    }
    return;
  }

  const { data: booking, error: bookErr } = await supabaseAdmin
    .from('bookings')
    .insert({
      user_id:        payment.user_id,
      package_id:     payment.package_id,
      payment_id:     payment.id,
      payment_method: 'MPESA',
      amount_paid:    payment.amount_kes,
      currency:       'KES',
      travelers:      payment.travelers ?? null,
      traveler_count: payment.traveler_count ?? null,
      status:         'confirmed',
      confirmed_at:   new Date().toISOString(),
    })
    .select('id, package:package_id(id, name, created_by, agent_name)')
    .single();

  if (bookErr) {
    // getStatus and recoverMissingBookings both recreate a missing booking.
    logger.error('[mpesa] booking insert failed', { paymentId: payment.id, error: bookErr.message });
    return;
  }

  try {
    await createBookingMessage(
      booking.id,
      payment.user_id,
      booking.package?.created_by || null,
      booking.package?.name || 'Your booked package',
      booking.package?.agent_name || 'Travel Agency'
    );
  } catch (msgErr) {
    logger.error('[mpesa] booking message failed', { bookingId: booking.id, error: msgErr.message });
  }

  try {
    await sendBookingReceiptEmail({ paymentId: payment.id, bookingId: booking.id });
  } catch (mailErr) {
    logger.error('[mpesa] receipt failed', { bookingId: booking.id, error: mailErr.message });
  }
}

// ── GET /api/payments/mpesa/status/:checkoutRequestId ────────────────────────
export const getStatus = async (req, res) => {
  try {
    const userId            = req.user?.id;
    const { checkoutRequestId } = req.params;

    if (!userId)
      return res.status(401).json({ success: false, message: 'Unauthorised' });

    if (!checkoutRequestId || !/^[a-zA-Z0-9_\-]{5,80}$/.test(checkoutRequestId))
      return res.status(400).json({ success: false, message: 'Invalid checkoutRequestId' });

    const { data: payment, error: payErr } = await supabaseAdmin
      .from('payments')
      .select('id, status, result_desc, user_id, package_id, amount_kes, travelers, traveler_count')
      .eq('checkout_request_id', checkoutRequestId)
      .eq('user_id', userId)
      .maybeSingle();

    if (payErr) {
      
      return res.status(500).json({ success: false, message: 'Server error' });
    }
    if (!payment)
      return res.status(404).json({ success: false, message: 'Payment not found' });

    // ── SUCCESS: return booking details, and create missing booking if needed ─
    if (payment.status === 'SUCCESS') {
      let { data: booking, error: bookingErr } = await supabaseAdmin
        .from('bookings')
        .select('id, status, amount_paid, confirmed_at, travelers, traveler_count, package:package_id(id, name, price, image_urls, duration, created_by, agent_name)')
        .eq('payment_id', payment.id)
        .maybeSingle();

      if (!booking) {
        const { data: newBooking, error: createErr } = await supabaseAdmin
          .from('bookings')
          .insert({
            user_id:        payment.user_id,
            package_id:     payment.package_id,
            payment_id:     payment.id,
            payment_method: 'MPESA',
            amount_paid:    payment.amount_kes,
            currency:       'KES',
            travelers:      payment.travelers ?? null,
            traveler_count: payment.traveler_count ?? null,
            status:         'confirmed',
            confirmed_at:   new Date().toISOString(),
          })
          .select('id, status, amount_paid, confirmed_at, travelers, traveler_count, package:package_id(id, name, price, image_urls, duration, created_by, agent_name)')
          .maybeSingle();

        if (createErr) {
          
        } else {
          booking = newBooking;
          

          // ─────────────────────────────────────────────────────────────────────
          // SEND AUTOMATED MESSAGE TO CLIENT AND AGENT (Status polling path)
          // ─────────────────────────────────────────────────────────────────────
          if (booking?.id) {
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
          }
        }
      }

      if (booking?.id) {
        try {
          await sendBookingReceiptEmail({ paymentId: payment.id, bookingId: booking.id });
        } catch (mailErr) {
          
        }
      }

      return res.json({ success: true, status: 'SUCCESS', booking });
    }

    // ── FAILED / CANCELLED ───────────────────────────────────────────────
    if (payment.status === 'FAILED' || payment.status === 'CANCELLED') {
      return res.json({ success: true, status: payment.status, resultDesc: payment.result_desc });
    }

    // ── PENDING: query Daraja as fallback ────────────────────────────────
    try {
      const darajaRes = await stkQuery(checkoutRequestId);
      const rc = darajaRes.ResultCode ?? darajaRes.resultCode;

      if (rc === '0' || rc === 0)
        return res.json({ success: true, status: 'PENDING' });

      if (classifyStkResult(rc) === 'failed' && String(rc) !== '1032') {
        await supabaseAdmin
          .from('payments')
          .update({ status: 'FAILED', result_code: String(rc), result_desc: darajaRes.ResultDesc ?? darajaRes.resultDesc })
          .eq('id', payment.id)
          .eq('status', 'PENDING');

        return res.json({ success: true, status: 'FAILED', resultDesc: darajaRes.ResultDesc ?? darajaRes.resultDesc });
      }
    } catch (qErr) {
      
    }

    return res.json({ success: true, status: 'PENDING' });

  } catch (err) {
    
    return res.status(500).json({ success: false, message: 'Server error' });
  }
};