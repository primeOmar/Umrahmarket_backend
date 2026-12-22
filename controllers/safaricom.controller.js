// controllers/safaricom.controller.js
// Safaricom M-PESA, new commercial model (PAYMENTS_MASTER_PLAN.md Phase 3, D1/D3/D4).
//
//   POST /api/payments/safaricom/quote          (JWT)    package price + M-Pesa fee breakdown
//   POST /api/payments/safaricom/initiate       (JWT)    STK push for price + fee
//   POST /api/payments/safaricom/callback       (public) STK result from Safaricom
//   GET  /api/payments/safaricom/status/:id     (JWT)    polling / STK query fallback
//   POST /api/payments/safaricom/payout/result  (public) B2B/B2C ResultURL
//   POST /api/payments/safaricom/payout/timeout (public) B2B/B2C QueueTimeOutURL
//
// Money: the customer pays the package price + the M-Pesa transaction fee (from
// the collection tariff) on top. The standard 6% is deducted from the price; the
// agency receives exactly price − 6%, paid automatically (§10). The B2B/B2C
// payout cost is Umrah Market's, out of the 6%. Separate from the legacy /api/payments/mpesa flow,
// which is left untouched.
import { supabaseAdmin } from '../config/supabase.js';
import { stkPush } from '../services/Mpesaservice.js';
import { queryStkOutcome, whenConfirmed } from '../services/mpesaConfirmation.service.js';
import { createBookingMessage } from './messagesController.js';
import { sendBookingReceiptEmail } from '../services/bookingReceipt.service.js';
import { prepareBookingCheckout, CheckoutError } from '../services/payments/bookingCheckout.js';
import { checkoutOptions } from '../services/payments/providers.registry.js';
import { safaricomQuote, safaricomFinancials, toFinancialsRow, FinancialsError } from '../services/payments/financials.js';
import {
  BOOKING_SELECT_FULL, claimSuccess, markFailedUnlessSucceeded, waitForBooking, insertBookingOnce,
} from '../services/payments/exactlyOnce.js';
import {
  queuePayout, findMpesaPayoutAccount, channelFor, handlePayoutResult, handlePayoutTimeout,
  approvePayout, cancelPayout, payoutConfig,
} from '../services/payments/payouts.service.js';
import { missingPayoutEnv } from '../services/payments/daraja.disbursement.js';
import { invalidateTariffCache } from '../services/payments/mpesaTariffs.js';

const MPESA_PHONE_RE = /^254[17]\d{8}$/;
const SAFARICOM_IPS = new Set([
  '196.201.214.200', '196.201.214.206', '196.201.213.114', '196.201.214.207',
  '196.201.214.208', '196.201.213.44', '196.201.212.127', '196.201.212.138',
  '196.201.212.129', '196.201.212.136', '196.201.212.74', '196.201.212.69',
]);
const ACK = { ResultCode: 0, ResultDesc: 'Accepted' };
const PAYMENT_SELECT =
  'id, user_id, package_id, amount_kes, collection_fee_kes, status, mpesa_ref, travelers, traveler_count, provider, created_at, checkout_request_id';

const maxTxnKes = () => Number(process.env.MPESA_MAX_TXN_KES ?? 250000);
const isProduction = () => (process.env.MPESA_ENV || 'sandbox').toLowerCase() === 'production';
// The first X-Forwarded-For entry is whatever the caller wrote. req.ip follows
// 'trust proxy' and is the address our own proxy saw. The allowlist is only a
// first filter: results are still confirmed with Safaricom (see callback).
const callerIp = (req) => String(req.ip || req.socket?.remoteAddress || '').replace(/^::ffff:/, '');
const fromSafaricom = (req) => !isProduction() || SAFARICOM_IPS.has(callerIp(req));

function collectionCallbackUrl() {
  if (process.env.SAFARICOM_COLLECTION_CALLBACK_URL) return process.env.SAFARICOM_COLLECTION_CALLBACK_URL;
  const base = process.env.MPESA_CALLBACK_URL || '';
  if (base.includes('/api/payments/mpesa/callback')) return base.replace('/api/payments/mpesa/callback', '/api/payments/safaricom/callback');
  if (process.env.BACKEND_PUBLIC_URL) return `${process.env.BACKEND_PUBLIC_URL.replace(/\/$/, '')}/api/payments/safaricom/callback`;
  return null;
}

export async function loadTariffs() {
  const { data, error } = await supabaseAdmin
    .from('provider_tariffs')
    .select('kind, min_amount, max_amount, fee, version, effective_from')
    .eq('provider', 'safaricom');
  if (error) throw error;
  return data || [];
}

async function availableForCheckout() {
  const { options } = await checkoutOptions({ currency: 'KES' });
  return options.some((o) => o.code === 'safaricom');
}

const checkoutErr = (res, err) => res.status(err.status).json({ success: false, message: err.message, ...(err.code ? { code: err.code } : {}) });

async function quoteFor(req) {
  const quote = await prepareBookingCheckout({
    user: req.user, packageId: req.body?.packageId, currency: 'KES', travelers: req.body?.travelers, allowedCurrencies: ['KES'],
  });
  const fees = safaricomQuote({ packagePriceKes: quote.amountKes, tariffs: await loadTariffs() });
  return { ...quote, fees, overLimit: fees.customerPays > maxTxnKes() };
}

function feeError(res, err) {
  if (err instanceof FinancialsError && err.code === 'TARIFF_NOT_CONFIGURED') {
    return res.status(503).json({ success: false, code: 'MPESA_FEES_NOT_CONFIGURED', message: 'M-Pesa is temporarily unavailable. Please pay by card.' });
  }
  return null;
}

// ── POST /quote ──────────────────────────────────────────────────────────────
export const quote = async (req, res) => {
  try {
    if (!(await availableForCheckout())) return res.status(403).json({ success: false, code: 'PROVIDER_UNAVAILABLE', message: 'M-Pesa is not available right now.' });
    const q = await quoteFor(req);
    return res.json({
      success: true,
      packagePrice: q.fees.packagePrice,
      collectionFee: q.fees.collectionFee,
      total: q.fees.customerPays,
      overLimit: q.overLimit,
      maxPerTransaction: maxTxnKes(),
    });
  } catch (err) {
    if (err instanceof CheckoutError) return checkoutErr(res, err);
    return feeError(res, err) || res.status(500).json({ success: false, message: 'Could not prepare the M-Pesa quote.' });
  }
};

// ── POST /initiate   Body: { packageId, phone, travelers } ──────────────────
export const initiate = async (req, res) => {
  try {
    const userId = req.user?.id;
    if (!userId) return res.status(401).json({ success: false, message: 'Unauthorised' });
    const phone = String(req.body?.phone || '');
    if (!MPESA_PHONE_RE.test(phone)) return res.status(400).json({ success: false, message: 'Invalid Safaricom number (must start 2547... or 2541...)' });

    const missing = ['MPESA_CONSUMER_KEY', 'MPESA_CONSUMER_SECRET', 'MPESA_SHORTCODE', 'MPESA_PASSKEY'].filter((k) => !process.env[k]);
    const callbackUrl = collectionCallbackUrl();
    if (missing.length || !callbackUrl) return res.status(500).json({ success: false, message: 'Payment provider misconfigured. Contact support.' });
    if (!(await availableForCheckout())) return res.status(403).json({ success: false, code: 'PROVIDER_UNAVAILABLE', message: 'M-Pesa is not available right now. Please pay by card.' });

    let q;
    try {
      q = await quoteFor(req);
    } catch (err) {
      if (err instanceof CheckoutError) return checkoutErr(res, err);
      const fe = feeError(res, err);
      if (fe) return fe;
      throw err;
    }
    if (q.overLimit) {
      return res.status(400).json({
        success: false, code: 'MPESA_LIMIT_EXCEEDED',
        message: `M-Pesa allows at most KES ${maxTxnKes().toLocaleString('en-KE')} per payment. Please pay by card.`,
      });
    }
    const { pkg, travelers, totalTravelers, sellRate, amountKes, amountUsd, fees } = q;

    const fiveMinAgo = new Date(Date.now() - 5 * 60_000).toISOString();
    const { data: recent } = await supabaseAdmin
      .from('payments')
      .select('checkout_request_id, travelers')
      .eq('user_id', userId).eq('package_id', pkg.id).eq('provider', 'safaricom').eq('status', 'PENDING')
      .gte('created_at', fiveMinAgo)
      .order('created_at', { ascending: false }).limit(1);
    const resume = recent?.[0];
    if (resume?.checkout_request_id && JSON.stringify(resume.travelers) === JSON.stringify(travelers)) {
      return res.json({ success: true, resumed: true, checkoutRequestId: resume.checkout_request_id,
        breakdown: { packagePrice: fees.packagePrice, collectionFee: fees.collectionFee, total: fees.customerPays } });
    }

    let daraja;
    try {
      daraja = await stkPush({
        phone,
        amount: fees.customerPays,
        accountRef: `PKG-${pkg.id.slice(-6).toUpperCase()}`,
        description: `Umrah Package (${totalTravelers} traveler${totalTravelers === 1 ? '' : 's'})`,
        callbackUrl,
      });
    } catch (err) {
      return res.status(502).json({ success: false, message: `M-Pesa error: ${err.message}` });
    }
    const checkoutRequestId = daraja?.CheckoutRequestID ?? daraja?.checkoutRequestId;
    if (!checkoutRequestId) return res.status(502).json({ success: false, message: 'Invalid M-Pesa response — please try again.' });

    const { error: insertErr } = await supabaseAdmin.from('payments').insert({
      user_id: userId,
      package_id: pkg.id,
      method: 'MPESA',
      provider: 'safaricom',
      status: 'PENDING',
      amount_kes: amountKes,                  // package price (what the agency sold)
      collection_fee_kes: fees.collectionFee, // M-Pesa fee, paid on top by the customer
      amount_usd: amountUsd,
      fx_rate_used: sellRate,
      currency: 'KES',
      travelers,
      traveler_count: totalTravelers,
      phone,
      merchant_request_id: daraja?.MerchantRequestID ?? null,
      checkout_request_id: checkoutRequestId,
    });
    if (insertErr) return res.status(500).json({ success: false, message: 'Payment prompt sent but could not be recorded. Contact support if you are charged.' });

    return res.json({ success: true, checkoutRequestId,
      breakdown: { packagePrice: fees.packagePrice, collectionFee: fees.collectionFee, total: fees.customerPays } });
  } catch (err) {
    console.error('[safaricom] initiate error', { error: err.message });
    return res.status(500).json({ success: false, message: 'Payment initiation failed. Please try again.' });
  }
};

// ── Apply an STK result exactly once ─────────────────────────────────────────
// Returns { outcome: 'SUCCESS'|'ALREADY'|'PENDING'|'FAILED', booking? }
export async function applyStkResult(payment, { resultCode, resultDesc, mpesaRef = null, amount = null }) {
  const rc = String(resultCode ?? '');
  if (rc === '') return { outcome: 'PENDING' };
  if (rc !== '0') {
    const marked = await markFailedUnlessSucceeded(payment.id, `M-Pesa ${rc}: ${resultDesc || 'not completed'}`);
    return { outcome: marked ? 'FAILED' : 'ALREADY' };
  }

  const expected = Number(payment.amount_kes) + Number(payment.collection_fee_kes || 0);
  if (amount != null && Math.abs(Number(amount) - expected) > 1) {
    const marked = await markFailedUnlessSucceeded(payment.id, `M-Pesa amount mismatch: paid ${amount}, expected ${expected}`);
    return { outcome: marked ? 'FAILED' : 'ALREADY' };
  }

  const won = await claimSuccess(payment.id, {
    mpesa_ref: mpesaRef, result_code: '0', result_desc: resultDesc || 'Confirmed', paid_at: new Date().toISOString(),
  });
  if (!won) {
    // A later callback may carry the receipt number the STK query didn't have.
    if (mpesaRef && !payment.mpesa_ref) {
      await supabaseAdmin.from('payments').update({ mpesa_ref: mpesaRef }).eq('id', payment.id).eq('status', 'SUCCESS');
    }
    return { outcome: 'ALREADY' };
  }

  const { booking } = await insertBookingOnce({
    user_id: payment.user_id,
    package_id: payment.package_id,
    payment_id: payment.id,
    payment_method: 'MPESA',
    amount_paid: Number(payment.amount_kes),
    currency: 'KES',
    travelers: payment.travelers ?? null,
    traveler_count: payment.traveler_count ?? null,
    status: 'confirmed',
    confirmed_at: new Date().toISOString(),
  }, BOOKING_SELECT_FULL);

  // Frozen financials + automatic payout. Never blocks the customer's booking.
  try {
    const agentId = booking?.package?.created_by
      ?? (await supabaseAdmin.from('packages').select('created_by').eq('id', payment.package_id).maybeSingle()).data?.created_by;
    const account = await findMpesaPayoutAccount(agentId);
    const fin = safaricomFinancials({
      packagePriceKes: payment.amount_kes,
      collectionFee: payment.collection_fee_kes,
      channel: channelFor(account),
      tariffs: await loadTariffs(),
    });
    await supabaseAdmin.from('payment_financials').upsert(
      { ...toFinancialsRow(payment.id, 'safaricom', fin), settlement_status: 'PENDING' },
      { onConflict: 'payment_id', ignoreDuplicates: true },
    );
    await queuePayout({ paymentId: payment.id, agentId, financials: fin });
  } catch (err) {
    console.error('[safaricom] financials/payout queue failed — needs reconciliation', { paymentId: payment.id, error: err.message });
  }

  if (booking?.id) {
    try {
      await createBookingMessage(booking.id, payment.user_id, booking.package?.created_by || null,
        booking.package?.name || 'Your booked package', booking.package?.agent_name || 'Travel Agency');
    } catch { /* never fail the payment on messaging */ }
    try {
      await sendBookingReceiptEmail({ paymentId: payment.id, bookingId: booking.id });
    } catch { /* never fail the payment on email */ }
  }
  return { outcome: 'SUCCESS', booking };
}

// ── POST /callback (Safaricom STK) ───────────────────────────────────────────
export const callback = async (req, res) => {
  if (!fromSafaricom(req)) return res.json(ACK);
  try {
    const cb = req.body?.Body?.stkCallback;
    if (!cb?.CheckoutRequestID) return res.json(ACK);
    const { data: payment } = await supabaseAdmin
      .from('payments').select(PAYMENT_SELECT)
      .eq('checkout_request_id', cb.CheckoutRequestID).eq('provider', 'safaricom')
      .maybeSingle();
    if (!payment) return res.json(ACK);

    // Anyone can POST a callback, so its result is only a hint. What counts is
    // Safaricom's answer to our own authenticated STK query. The receipt number
    // is kept for the record only; the amount is the one we pushed.
    const meta = Object.fromEntries((cb.CallbackMetadata?.Item || []).map((i) => [i.Name, i.Value]));
    await whenConfirmed(cb.CheckoutRequestID, meta.MpesaReceiptNumber || null, (outcome, receipt) =>
      applyStkResult(payment, {
        resultCode: outcome.code, resultDesc: outcome.desc,
        mpesaRef: outcome.state === 'success' ? receipt : null,
      }));
  } catch (err) {
    console.error('[safaricom] callback error', { error: err.message });
  }
  return res.json(ACK);
};

// ── GET /status/:checkoutRequestId ───────────────────────────────────────────
export const status = async (req, res) => {
  try {
    const userId = req.user?.id;
    const { checkoutRequestId } = req.params;
    if (!userId) return res.status(401).json({ success: false, message: 'Unauthorised' });
    const { data: payment } = await supabaseAdmin
      .from('payments').select(PAYMENT_SELECT)
      .eq('checkout_request_id', checkoutRequestId).eq('user_id', userId).eq('provider', 'safaricom')
      .maybeSingle();
    if (!payment) return res.status(404).json({ success: false, message: 'Payment not found' });

    const done = async () => res.json({ success: true, status: 'SUCCESS', booking: await waitForBooking(payment.id) });
    if (payment.status === 'SUCCESS') return done();
    if (payment.status === 'FAILED' || payment.status === 'CANCELLED') {
      return res.json({ success: true, status: payment.status, message: 'The M-Pesa payment was not completed.' });
    }

    // Callback not here yet: ask Safaricom directly (after a short grace period).
    const ageSec = (Date.now() - new Date(payment.created_at).getTime()) / 1000;
    if (ageSec > 15) {
      // "Still processing" codes stay pending: failing them could lose a real payment.
      const q = await queryStkOutcome(checkoutRequestId);
      if (q.state !== 'pending') {
        const r = await applyStkResult(payment, { resultCode: q.code, resultDesc: q.desc });
        if (r.outcome === 'SUCCESS' || r.outcome === 'ALREADY') return done();
        if (r.outcome === 'FAILED') return res.json({ success: true, status: 'FAILED', message: 'The M-Pesa payment was not completed.' });
      }
    }
    return res.json({ success: true, status: 'PENDING' });
  } catch (err) {
    return res.status(500).json({ success: false, message: 'Could not check payment status.' });
  }
};

// ── Payout callbacks (Safaricom B2B/B2C) ─────────────────────────────────────
export const payoutResult = async (req, res) => {
  if (!fromSafaricom(req)) return res.json(ACK);
  try { await handlePayoutResult(req.body); } catch (err) { console.error('[safaricom] payout result error', { error: err.message }); }
  return res.json(ACK);
};

export const payoutTimeout = async (req, res) => {
  if (!fromSafaricom(req)) return res.json(ACK);
  try { await handlePayoutTimeout(req.body); } catch (err) { console.error('[safaricom] payout timeout error', { error: err.message }); }
  return res.json(ACK);
};

// ── Superadmin (mounted at /api/superadmin/payments/safaricom) ──────────────
async function audit(req, action, resourceId, reason, status = 'success', errorMsg = '') {
  try {
    await supabaseAdmin.from('superadmin_audit_logs').insert({
      superadmin_id: req.superadmin?.id, action, resource_type: 'safaricom', resource_id: String(resourceId),
      reason, status, error_message: errorMsg,
      ip_address: callerIp(req) || req.ip || 'unknown', user_agent: req.get?.('user-agent') || 'unknown',
    });
  } catch { /* audit must not block */ }
}

export const adminConfig = (_req, res) => {
  const cfg = payoutConfig();
  return res.json({ success: true, data: { ...cfg, maxPerTransactionKes: maxTxnKes(), missingPayoutEnv: missingPayoutEnv(), collectionCallbackUrl: collectionCallbackUrl() } });
};

export const adminListTariffs = async (_req, res) => {
  const { data, error } = await supabaseAdmin.from('provider_tariffs')
    .select('id, kind, min_amount, max_amount, fee, version, effective_from, created_by').eq('provider', 'safaricom');
  if (error) return res.status(500).json({ success: false, message: 'Failed to load tariffs' });
  return res.json({ success: true, data: data || [] });
};

/** Body: { kind, minAmount, maxAmount, fee, version, effectiveFrom? } */
export const adminAddTariff = async (req, res) => {
  const { kind, version } = req.body || {};
  const min = Number(req.body?.minAmount), max = Number(req.body?.maxAmount), fee = Number(req.body?.fee);
  if (!['collection', 'disbursement_b2b', 'disbursement_b2c'].includes(kind)) return res.status(400).json({ success: false, message: 'kind must be collection, disbursement_b2b or disbursement_b2c' });
  if (![min, max, fee].every(Number.isFinite) || min < 0 || max < min || fee < 0) return res.status(400).json({ success: false, message: 'Invalid band: need 0 ≤ minAmount ≤ maxAmount and fee ≥ 0' });
  if (!version) return res.status(400).json({ success: false, message: 'version is required (e.g. "safaricom-2026-12")' });
  const row = {
    provider: 'safaricom', kind, min_amount: min, max_amount: max, fee, version,
    effective_from: req.body?.effectiveFrom ? new Date(req.body.effectiveFrom).toISOString() : new Date().toISOString(),
    created_by: String(req.superadmin?.id ?? ''),
  };
  const { error } = await supabaseAdmin.from('provider_tariffs').insert(row);
  if (error) return res.status(500).json({ success: false, message: 'Failed to save tariff' });
  await audit(req, 'SAFARICOM_TARIFF_ADDED', version, `${kind} ${min}-${max}: ${fee}`);
  invalidateTariffCache();   // pay-in-bits M-Pesa fees use the new band at once
  return res.json({ success: true, data: row });
};

/** Body: { agentId, channel: 'PAYBILL'|'TILL'|'PHONE', number, accountRef? } */
export const adminUpsertPayoutAccount = async (req, res) => {
  const { agentId, accountRef } = req.body || {};
  const channel = String(req.body?.channel || '').toUpperCase();
  const number = String(req.body?.number || '').trim();
  if (!agentId || !['PAYBILL', 'TILL', 'PHONE'].includes(channel)) return res.status(400).json({ success: false, message: 'agentId and channel (PAYBILL, TILL or PHONE) are required' });
  if (channel === 'PHONE' ? !MPESA_PHONE_RE.test(number) : !/^\d{5,7}$/.test(number)) {
    return res.status(400).json({ success: false, message: channel === 'PHONE' ? 'Phone must be 2547XXXXXXXX or 2541XXXXXXXX' : 'Paybill/Till must be 5–7 digits' });
  }
  if (channel === 'PAYBILL' && !accountRef) return res.status(400).json({ success: false, message: 'accountRef is required for a Paybill' });

  const { data: agent } = await supabaseAdmin.from('profiles').select('id').eq('id', agentId).maybeSingle();
  if (!agent) return res.status(404).json({ success: false, message: 'Agency not found' });

  const now = new Date().toISOString();
  const row = {
    agent_id: agentId, provider: 'safaricom', mpesa_channel: channel, mpesa_number: number,
    mpesa_account_ref: channel === 'PAYBILL' ? String(accountRef).slice(0, 13) : null,
    verified_at: now, verified_by: String(req.superadmin?.id ?? ''), updated_at: now,
  };
  const { data: existing } = await supabaseAdmin.from('agency_payout_accounts')
    .select('id').eq('agent_id', agentId).eq('provider', 'safaricom').limit(1);
  const { error } = existing?.[0]
    ? await supabaseAdmin.from('agency_payout_accounts').update(row).eq('id', existing[0].id)
    : await supabaseAdmin.from('agency_payout_accounts').insert(row);
  if (error) return res.status(500).json({ success: false, message: 'Failed to save payout account' });
  await audit(req, 'SAFARICOM_PAYOUT_ACCOUNT_SAVED', agentId, `${channel} ${number}`);
  return res.json({ success: true, data: row });
};

export const adminListPayouts = async (req, res) => {
  let q = supabaseAdmin.from('payout_requests').select('*').order('created_at', { ascending: false }).limit(500);
  if (req.query.status) q = q.eq('status', String(req.query.status).toUpperCase());
  const { data, error } = await q;
  if (error) return res.status(500).json({ success: false, message: 'Failed to load payouts' });

  // Attach package + agency names so the review screen is readable.
  const ids = [...new Set((data || []).map((r) => r.payment_id).filter(Boolean))];
  let byPayment = new Map();
  if (ids.length) {
    const { data: pays } = await supabaseAdmin.from('payments')
      .select('id, paid_at, mpesa_ref, package:packages(name, created_by, agent:profiles!packages_created_by_fkey(first_name, last_name, agent_number))')
      .in('id', ids);
    byPayment = new Map((pays || []).map((p) => [p.id, p]));
  }
  const rows = (data || []).map((r) => {
    const p = byPayment.get(r.payment_id);
    const agent = p?.package?.agent;
    return {
      ...r,
      packageName: p?.package?.name ?? null,
      agentId: p?.package?.created_by ?? null,
      agentName: agent ? `${agent.first_name ?? ''} ${agent.last_name ?? ''}`.trim() : null,
      agentNumber: agent?.agent_number ?? null,
      paymentRef: p?.mpesa_ref ?? null,
      paidAt: p?.paid_at ?? null,
    };
  });
  return res.json({ success: true, data: rows });
};

export const adminListPayoutAccounts = async (_req, res) => {
  const { data, error } = await supabaseAdmin.from('agency_payout_accounts')
    .select('id, agent_id, mpesa_channel, mpesa_number, mpesa_account_ref, verified_at, verified_by, updated_at')
    .eq('provider', 'safaricom');
  if (error) return res.status(500).json({ success: false, message: 'Failed to load payout accounts' });
  const ids = [...new Set((data || []).map((r) => r.agent_id))];
  let names = new Map();
  if (ids.length) {
    const { data: profs } = await supabaseAdmin.from('profiles').select('id, first_name, last_name, agent_number').in('id', ids);
    names = new Map((profs || []).map((p) => [p.id, p]));
  }
  return res.json({
    success: true,
    data: (data || []).map((r) => {
      const p = names.get(r.agent_id);
      return { ...r, agentName: p ? `${p.first_name ?? ''} ${p.last_name ?? ''}`.trim() : null, agentNumber: p?.agent_number ?? null };
    }),
  });
};

export const adminApprovePayout = async (req, res) => {
  const r = await approvePayout(req.params.id, req.superadmin?.id, { confirmedNotPaid: req.body?.confirmedNotPaid === true });
  if (!r.ok) {
    const msg = r.reason === 'CONFIRM_NOT_PAID_REQUIRED'
      ? 'This payout may already have been paid. Check the M-Pesa org portal, then approve with confirmedNotPaid: true.'
      : 'Payout is not awaiting review.';
    return res.status(409).json({ success: false, code: r.reason, message: msg });
  }
  await audit(req, 'SAFARICOM_PAYOUT_APPROVED', req.params.id, req.body?.confirmedNotPaid ? 'confirmed not paid' : '');
  return res.json({ success: true });
};

export const adminCancelPayout = async (req, res) => {
  const ok = await cancelPayout(req.params.id, req.superadmin?.id, req.body?.reason);
  if (!ok) return res.status(409).json({ success: false, message: 'Payout cannot be cancelled in its current state.' });
  await audit(req, 'SAFARICOM_PAYOUT_CANCELLED', req.params.id, req.body?.reason || '');
  return res.json({ success: true });
};
