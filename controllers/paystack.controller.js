// controllers/paystack.controller.js
// Paystack booking payments with automatic split settlement (PAYMENTS_MASTER_PLAN.md Phase 2).
//
//   POST /api/payments/paystack/initialize  (JWT): create a split transaction
//   POST /api/payments/paystack/verify      (JWT): customer-side confirmation (polling)
//   POST /api/payments/paystack/webhook     (public, HMAC-signed): Paystack's notification
//
// Money model: the standard 6% of the package price is the split's
// transaction_charge and Paystack's fee comes out of it (bearer: 'account'), so the
// agency subaccount receives exactly price − 6%. International cards pay +1.3% on
// top (the pilgrim chooses before paying; card-only checkout), which goes to
// Umrah Market's side too. KES and USD. Figures are frozen in payment_financials.
//
// Independent of PesaPal: separate routes, method 'PAYSTACK', provider 'paystack'.
import crypto from 'crypto';
import { supabaseAdmin } from '../config/supabase.js';
import { createBookingMessage } from './messagesController.js';
import { sendBookingReceiptEmail } from '../services/bookingReceipt.service.js';
import { prepareBookingCheckout, CheckoutError } from '../services/payments/bookingCheckout.js';
import { checkoutOptions } from '../services/payments/providers.registry.js';
import { paystackSplitParams, paystackFinancials, toFinancialsRow, CARD_REGIONS, NEW_MODEL_COMMISSION_PCT } from '../services/payments/financials.js';
import {
  initializeTransaction, verifyTransaction, isValidWebhookSignature,
  createSubaccount, updateSubaccount, fetchSubaccount, listBanks, isTestMode,
} from '../services/payments/paystack.client.js';
import { resyncBankSubaccount, approvedBankRows, PayoutDetailsError } from '../services/payments/agentPayoutDetails.service.js';
import {
  BOOKING_SELECT_FULL, claimSuccess, markFailedUnlessSucceeded, waitForBooking, insertBookingOnce,
} from '../services/payments/exactlyOnce.js';

const PAYMENT_SELECT =
  'id, user_id, package_id, amount_kes, amount_usd, currency, status, travelers, traveler_count, paystack_reference, provider, card_region, card_surcharge';

const toMinor = (major) => Math.round(Number(major) * 100);
const packagePriceOf = (p) => (p.currency === 'USD' ? Number(p.amount_usd) : Number(p.amount_kes));
/** What the pilgrim was asked to pay: price + international card surcharge (if any). */
const chargedOf = (p) => toMinor(packagePriceOf(p)) + toMinor(p.card_surcharge || 0);

// ─────────────────────────────────────────────────────────────────────────────
// Core: apply a Paystack transaction result to our payment, exactly once.
// Returns { outcome: 'SUCCESS'|'ALREADY'|'PENDING'|'FAILED', booking?, message? }
// ─────────────────────────────────────────────────────────────────────────────
export async function applyPaystackResult(payment, tx) {
  const status = String(tx?.status || '').toLowerCase();

  if (status !== 'success') {
    // 'abandoned' / 'ongoing' / 'pending' / 'processing' / 'queued' are not final:
    // the customer may still be on Paystack's page. Never lock those as FAILED.
    if (['failed', 'reversed'].includes(status)) {
      const marked = await markFailedUnlessSucceeded(payment.id, `Paystack: ${status}`);
      return marked ? { outcome: 'FAILED', message: `Payment ${status}. Please try again.` } : { outcome: 'ALREADY' };
    }
    return { outcome: 'PENDING' };
  }

  // Integrity checks against what WE recorded, never against the client.
  const currency = payment.currency || 'KES';
  const fail = async (desc, message) => {
    const marked = await markFailedUnlessSucceeded(payment.id, desc);
    return marked ? { outcome: 'FAILED', message } : { outcome: 'ALREADY' };
  };
  if (tx.reference !== payment.paystack_reference) return fail('Paystack: reference mismatch', 'Payment reference mismatch. Contact support.');
  if (String(tx.currency || '').toUpperCase() !== currency) return fail('Paystack: currency mismatch', 'Currency mismatch. Contact support.');
  if (Number(tx.amount) !== chargedOf(payment)) return fail('Paystack: amount mismatch', 'Amount mismatch. Contact support.');

  // The split pays the agency directly (Paystack → subaccount), so UmrahMarket owes
  // nothing further: mark it disbursed in the same atomic update. This keeps it out
  // of the manual "pending disbursement" queue.
  const paidAt = tx.paid_at || tx.paidAt || new Date().toISOString();
  const won = await claimSuccess(payment.id, {
    result_desc: 'Paystack: success',
    result_code: tx.id != null ? String(tx.id) : null,
    paid_at: paidAt,
    disbursed: true,
    disbursed_at: paidAt,
    disbursed_by: 'auto:paystack-split',
  });
  if (!won) return { outcome: 'ALREADY' };

  const { booking, error: bookErr } = await insertBookingOnce({
    user_id: payment.user_id,
    package_id: payment.package_id,
    payment_id: payment.id,
    payment_method: 'PAYSTACK',
    amount_paid: packagePriceOf(payment),
    currency,
    travelers: payment.travelers ?? null,
    traveler_count: payment.traveler_count ?? null,
    status: 'confirmed',
    confirmed_at: new Date().toISOString(),
  }, BOOKING_SELECT_FULL);

  // Frozen financial snapshot: standard 6%, actual Paystack fee (Umrah Market's cost).
  // Never fails the booking.
  try {
    const fin = paystackFinancials({
      packagePrice: packagePriceOf(payment), currency, paystackFeeMinor: tx.fees, cardRegion: payment.card_region,
    });
    await supabaseAdmin.from('payment_financials').upsert(
      {
        ...toFinancialsRow(payment.id, 'paystack', fin),
        // Split is final at payment time (actual Paystack fee from tx.fees); Paystack
        // then pays the subaccount's bank on its own settlement schedule.
        settlement_status: 'SETTLED',
        actual_settlement: fin.expectedSettlement,
        settled_at: paidAt,
        settlement_reference: tx.id != null ? String(tx.id) : null,
      },
      { onConflict: 'payment_id', ignoreDuplicates: true },
    );
  } catch (finErr) {
    console.error('[paystack] financial snapshot failed', { paymentId: payment.id, error: finErr.message });
  }

  if (bookErr || !booking) {
    console.error('[paystack] booking creation failed', { paymentId: payment.id, error: bookErr?.message });
    return { outcome: 'SUCCESS', booking: null, warning: 'Payment confirmed but booking creation failed. Contact support.' };
  }

  try {
    await createBookingMessage(
      booking.id, payment.user_id, booking.package?.created_by || null,
      booking.package?.name || 'Your booked package', booking.package?.agent_name || 'Travel Agency',
    );
  } catch { /* messaging must not fail the payment */ }
  try {
    const r = await sendBookingReceiptEmail({ paymentId: payment.id, bookingId: booking.id });
    if (!r?.success) console.error('[paystack] receipt email not sent', { paymentId: payment.id, reason: r?.reason });
  } catch (mailErr) {
    console.error('[paystack] receipt email threw', { paymentId: payment.id, error: mailErr.message });
  }

  return { outcome: 'SUCCESS', booking };
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/payments/paystack/initialize   Body: { packageId, currency, travelers, cardRegion }
//   cardRegion: 'local' (default) | 'international' (+1.3%, card only)
// ─────────────────────────────────────────────────────────────────────────────
export const initialize = async (req, res) => {
  try {
    const userId = req.user?.id;
    if (!userId) return res.status(401).json({ success: false, message: 'Unauthorised' });

    if (!process.env.PAYSTACK_SECRET_KEY || !process.env.PAYSTACK_CALLBACK_URL) {
      return res.status(500).json({ success: false, message: 'Payment provider misconfigured. Contact support.' });
    }
    const email = req.user?.email;
    if (!email) return res.status(400).json({ success: false, message: 'An email address is required to pay with Paystack.' });

    const requested = String(req.body?.currency || 'KES').toUpperCase();
    const { options } = await checkoutOptions({ currency: ['KES', 'USD'].includes(requested) ? requested : 'KES' });
    if (!options.some((o) => o.code === 'paystack')) {
      return res.status(403).json({ success: false, code: 'PROVIDER_UNAVAILABLE', message: 'Paystack is not available right now. Please choose another payment method.' });
    }

    let quote;
    try {
      quote = await prepareBookingCheckout({
        user: req.user, packageId: req.body?.packageId, currency: req.body?.currency, travelers: req.body?.travelers,
      });
    } catch (err) {
      if (err instanceof CheckoutError) return res.status(err.status).json({ success: false, message: err.message, ...(err.code ? { code: err.code } : {}) });
      throw err;
    }
    const { pkg, travelers, totalTravelers, sellRate, amountKes, amountUsd, currency } = quote;
    const packageId = pkg.id;

    // The agency must have a verified Paystack subaccount for this currency.
    const { data: account } = await supabaseAdmin
      .from('agency_payout_accounts')
      .select('paystack_subaccount_code, verified_at')
      .eq('agent_id', pkg.created_by)
      .eq('provider', 'paystack')
      .eq('settlement_currency', currency)
      .not('verified_at', 'is', null)
      .maybeSingle();
    if (!account?.paystack_subaccount_code) {
      return res.status(409).json({
        success: false, code: 'AGENCY_NOT_ONBOARDED',
        message: 'This agency cannot accept Paystack payments yet. Please choose another payment method.',
      });
    }

    const rawRegion = req.body?.cardRegion;
    if (rawRegion != null && !CARD_REGIONS.includes(rawRegion)) {
      return res.status(400).json({ success: false, message: 'cardRegion must be local or international' });
    }
    const cardRegion = rawRegion || 'local';
    const packagePrice = currency === 'USD' ? amountUsd : amountKes;
    const split = paystackSplitParams({ packagePrice, currency, cardRegion });
    const cardSurcharge = split.surchargeMinor / 100;

    // Resume a PENDING attempt (< 10 min, same travellers + currency) instead of a new one.
    const tenMinAgo = new Date(Date.now() - 10 * 60_000).toISOString();
    const { data: existing } = await supabaseAdmin
      .from('payments')
      .select('id, paystack_reference, paystack_access_code, travelers, currency, card_region')
      .eq('user_id', userId)
      .eq('package_id', packageId)
      .eq('provider', 'paystack')
      .eq('status', 'PENDING')
      .eq('currency', currency)
      .gte('created_at', tenMinAgo)
      .order('created_at', { ascending: false })
      .limit(1);
    const resume = existing?.[0];
    if (resume?.paystack_access_code && JSON.stringify(resume.travelers) === JSON.stringify(travelers)
      && (resume.card_region || 'local') === cardRegion) {
      return res.json({
        success: true, resumed: true,
        authorizationUrl: `https://checkout.paystack.com/${resume.paystack_access_code}`,
        reference: resume.paystack_reference, accessCode: resume.paystack_access_code,
      });
    }

    const reference = `UMP-${String(userId).slice(-6).toUpperCase()}-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
    let tx;
    try {
      tx = await initializeTransaction({
        email,
        amount: split.amount,
        currency,
        reference,
        callback_url: `${process.env.PAYSTACK_CALLBACK_URL}/${packageId}`,
        subaccount: account.paystack_subaccount_code,
        transaction_charge: split.transaction_charge,
        bearer: split.bearer,
        ...(cardRegion === 'international' ? { channels: ['card'] } : {}),
        metadata: { purpose: 'booking', package_id: packageId, user_id: userId, traveler_count: totalTravelers, card_region: cardRegion },
      });
    } catch (psErr) {
      return res.status(502).json({ success: false, message: `Payment initiation failed: ${psErr.message}` });
    }
    if (!tx?.authorization_url || !tx?.access_code) {
      return res.status(502).json({ success: false, message: 'Invalid response from payment provider' });
    }

    const { error: insertErr } = await supabaseAdmin.from('payments').insert({
      user_id: userId,
      package_id: packageId,
      method: 'PAYSTACK',
      provider: 'paystack',
      status: 'PENDING',
      amount_kes: amountKes,
      amount_usd: amountUsd,
      fx_rate_used: sellRate,
      currency,
      travelers,
      traveler_count: totalTravelers,
      phone: req.user?.phone || 'N/A',
      paystack_reference: reference,
      paystack_access_code: tx.access_code,
      card_region: cardRegion,
      card_surcharge: cardSurcharge,   // in the payment currency; 0 for local
    });
    if (insertErr) {
      return res.status(500).json({ success: false, message: 'Payment initiated but could not be recorded. Contact support.' });
    }

    return res.json({ success: true, authorizationUrl: tx.authorization_url, reference, accessCode: tx.access_code });
  } catch (err) {
    console.error('[paystack] initialize error', { error: err.message });
    return res.status(500).json({ success: false, message: 'Server error. Please try again.' });
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/payments/paystack/verify   Body: { reference, packageId }
// ─────────────────────────────────────────────────────────────────────────────
export const verify = async (req, res) => {
  try {
    const userId = req.user?.id;
    const { reference, packageId } = req.body || {};
    if (!userId) return res.status(401).json({ success: false, message: 'Unauthorised' });
    if (!reference || !packageId) return res.status(400).json({ success: false, message: 'reference and packageId are required' });
    if (!/^[A-Za-z0-9-]{8,100}$/.test(reference)) return res.status(400).json({ success: false, message: 'Invalid reference' });

    const { data: payment } = await supabaseAdmin
      .from('payments')
      .select(PAYMENT_SELECT)
      .eq('paystack_reference', reference)
      .eq('user_id', userId)            // IDOR guard
      .eq('package_id', packageId)
      .maybeSingle();
    if (!payment) return res.status(404).json({ success: false, message: 'Payment record not found. Contact support.' });

    if (payment.status === 'SUCCESS') {
      return res.json({ success: true, status: 'SUCCESS', alreadyProcessed: true, booking: await waitForBooking(payment.id) });
    }

    let tx;
    try {
      tx = await verifyTransaction(reference);
    } catch {
      return res.status(502).json({ success: false, message: 'Could not verify payment. Contact support if charged.' });
    }

    const result = await applyPaystackResult(payment, tx);
    switch (result.outcome) {
      case 'PENDING': return res.json({ success: true, status: 'PENDING' });
      case 'FAILED':  return res.status(400).json({ success: false, message: result.message });
      case 'ALREADY': return res.json({ success: true, status: 'SUCCESS', alreadyProcessed: true, booking: await waitForBooking(payment.id) });
      default:        return res.json({ success: true, status: 'SUCCESS', booking: result.booking, ...(result.warning ? { warning: result.warning } : {}) });
    }
  } catch (err) {
    console.error('[paystack] verify error', { error: err.message });
    return res.status(500).json({ success: false, message: 'Server error during payment verification.' });
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// POST /api/payments/paystack/webhook   (public; authenticated by HMAC signature)
// Requires req.rawBody (captured in server.js for this path only).
// ─────────────────────────────────────────────────────────────────────────────
export const webhook = async (req, res) => {
  if (!isValidWebhookSignature(req.rawBody, req.headers['x-paystack-signature'])) {
    return res.status(401).json({ success: false });
  }
  let event;
  try {
    event = JSON.parse(req.rawBody.toString('utf8'));
  } catch {
    return res.status(400).json({ success: false });
  }

  try {
    // Package deposit plans (UMD-… references) have their own ledger.
    if (event?.event === 'charge.success' && /^UMD-/.test(String(event.data?.reference || ''))) {
      const { settleDepositByReference } = await import('../services/payments/depositPlans.service.js');
      await settleDepositByReference(event.data.reference);
      return res.status(200).json({ success: true });
    }
    // Lipa Mdogo Mdogo savings card deposits (LMM-… references).
    if (event?.event === 'charge.success' && /^LMM-/.test(String(event.data?.reference || ''))) {
      const { handleSavingsPaystackEvent } = await import('./savings.controller.js');
      await handleSavingsPaystackEvent(event.data.reference);
      return res.status(200).json({ success: true });
    }
    if (event?.event === 'charge.success' && event.data?.reference) {
      const { data: payment } = await supabaseAdmin
        .from('payments')
        .select(PAYMENT_SELECT)
        .eq('paystack_reference', event.data.reference)
        .maybeSingle();
      if (payment && payment.status !== 'SUCCESS') {
        // Defence in depth: confirm with Paystack's API rather than the event body alone.
        const tx = await verifyTransaction(event.data.reference);
        await applyPaystackResult(payment, tx);
      }
    }
  } catch (err) {
    // Still 200: the customer's verify call is the parallel path, and a failed
    // webhook would otherwise be retried by Paystack for hours.
    console.error('[paystack] webhook processing error', { event: event?.event, error: err.message });
  }
  return res.status(200).json({ success: true });
};

// ─────────────────────────────────────────────────────────────────────────────
// Superadmin: agency subaccounts (mounted under /api/superadmin/payments/paystack)
// ─────────────────────────────────────────────────────────────────────────────
async function audit(req, action, resourceId, reason, status = 'success', errorMsg = '') {
  try {
    await supabaseAdmin.from('superadmin_audit_logs').insert({
      superadmin_id: req.superadmin?.id, action, resource_type: 'paystack_subaccount',
      resource_id: String(resourceId), reason, status, error_message: errorMsg,
      ip_address: (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown',
      user_agent: req.get?.('user-agent') || 'unknown',
    });
  } catch { /* audit must not block */ }
}

export const adminListBanks = async (req, res) => {
  try {
    const currency = String(req.query.currency || 'KES').toUpperCase();
    const banks = await listBanks(currency);
    return res.json({ success: true, data: (banks || []).map((b) => ({ name: b.name, code: b.code, currency: b.currency, type: b.type })) });
  } catch (err) {
    return res.status(err.status || 502).json({ success: false, message: err.message });
  }
};

// Is this stored code really a subaccount for the key the server uses now?
async function paystackHealth(code) {
  try {
    const sub = await fetchSubaccount(code);
    return {
      paystackStatus: sub?.active === false ? 'inactive' : 'found',
      paystackBusinessName: sub?.business_name ?? null,
      paystackBank: sub?.settlement_bank ?? null,
      paystackAccount: sub?.account_number ? `•••• ${String(sub.account_number).slice(-4)}` : null,
    };
  } catch (err) {
    const msg = String(err?.message || 'Paystack error');
    return /not\s*found/i.test(msg)
      ? { paystackStatus: 'missing', paystackError: 'Not found in Paystack with the current key' }
      : { paystackStatus: 'error', paystackError: msg };
  }
}

export const adminListSubaccounts = async (req, res) => {
  const { data, error } = await supabaseAdmin
    .from('agency_payout_accounts')
    .select('id, agent_id, provider, paystack_subaccount_code, settlement_currency, verified_at, verified_by, created_at, updated_at')
    .eq('provider', 'paystack');
  if (error) return res.status(500).json({ success: false, message: `Failed to load subaccounts: ${error.message}` });
  const mode = process.env.PAYSTACK_SECRET_KEY ? (isTestMode() ? 'test' : 'live') : 'not-configured';
  const check = String(req.query?.check || '') === '1' && mode !== 'not-configured';
  const health = check
    ? new Map(await Promise.all((data || []).map(async (r) => [r.id, await paystackHealth(r.paystack_subaccount_code)])))
    : new Map();
  let approved = [];
  try { approved = await approvedBankRows(); } catch { /* table missing: nothing to compare */ }
  const has = new Set((data || []).map((r) => `${r.agent_id}|${r.settlement_currency}`));
  const approvedWithoutSubaccount = approved.filter((b) => !has.has(`${b.agentId}|${b.currency}`));
  const ids = [...new Set((data || []).map((r) => r.agent_id))];
  let names = new Map();
  if (ids.length) {
    const { data: profs } = await supabaseAdmin.from('profiles').select('id, first_name, last_name, agent_number').in('id', ids);
    names = new Map((profs || []).map((p) => [p.id, p]));
  }
  return res.json({
    success: true,
    mode,
    checked: check,
    approvedWithoutSubaccount,
    data: (data || []).map((r) => {
      const p = names.get(r.agent_id);
      return { ...r, ...(health.get(r.id) || {}), agentName: p ? `${p.first_name ?? ''} ${p.last_name ?? ''}`.trim() : null, agentNumber: p?.agent_number ?? null };
    }),
  });
};

/** Body: { agentId, currency } → (re)create the subaccount from approved bank details. */
export const adminResyncSubaccount = async (req, res) => {
  const agentId = String(req.body?.agentId || '');
  const currency = String(req.body?.currency || 'KES').toUpperCase();
  if (!/^[0-9a-f-]{36}$/i.test(agentId)) return res.status(400).json({ success: false, message: 'agentId is required' });
  try {
    const out = await resyncBankSubaccount(agentId, currency, req.superadmin?.id);
    await audit(req, 'PAYSTACK_SUBACCOUNT_RESYNC', agentId, `${currency} ${out.code}`);
    return res.json({
      success: true,
      data: out,
      message: `${out.created ? 'Created' : 'Updated'} Paystack subaccount ${out.code} (${out.mode} mode).`,
    });
  } catch (err) {
    await audit(req, 'PAYSTACK_SUBACCOUNT_RESYNC', agentId, currency, 'failed', String(err?.message || '').slice(0, 300));
    const status = err instanceof PayoutDetailsError ? err.status : 502;
    return res.status(status).json({ success: false, code: err?.code, message: err?.message || 'Paystack error' });
  }
};

/** Body: { agentId, currency, businessName, settlementBank, accountNumber, contactEmail? } */
export const adminUpsertSubaccount = async (req, res) => {
  const { agentId, businessName, settlementBank, accountNumber, contactEmail } = req.body || {};
  const currency = String(req.body?.currency || 'KES').toUpperCase();
  // Link mode: a subaccount already created in the Paystack dashboard (e.g. in
  // Test mode, where Paystack may refuse API-created Kenyan bank accounts).
  const linkCode = String(req.body?.subaccountCode || '').trim();
  if (linkCode && !/^ACCT_[A-Za-z0-9]+$/.test(linkCode)) {
    return res.status(400).json({ success: false, message: 'Subaccount code must look like ACCT_xxxxxxxx' });
  }
  if (!agentId || (!linkCode && (!businessName || !settlementBank || !accountNumber))) {
    return res.status(400).json({ success: false, message: linkCode ? 'agentId is required' : 'agentId, businessName, settlementBank and accountNumber are required (or link an existing subaccount code)' });
  }
  if (!['KES', 'USD'].includes(currency)) return res.status(400).json({ success: false, message: 'currency must be KES or USD' });

  try {
    const { data: agent } = await supabaseAdmin.from('profiles').select('id').eq('id', agentId).maybeSingle();
    if (!agent) return res.status(404).json({ success: false, message: 'Agency not found' });

    const { data: existing } = await supabaseAdmin
      .from('agency_payout_accounts')
      .select('id, paystack_subaccount_code')
      .eq('agent_id', agentId).eq('provider', 'paystack').eq('settlement_currency', currency)
      .maybeSingle();

    let code;
    if (linkCode) {
      const sub = await fetchSubaccount(linkCode);
      if (!sub?.subaccount_code) throw new Error('Paystack did not find that subaccount');
      if (sub.active === false) return res.status(409).json({ success: false, message: 'That Paystack subaccount is inactive' });
      if (sub.currency && String(sub.currency).toUpperCase() !== currency) {
        return res.status(409).json({ success: false, message: `That subaccount settles in ${sub.currency}, not ${currency}` });
      }
      code = sub.subaccount_code;
    } else {
      const payload = {
        business_name: businessName,
        settlement_bank: settlementBank,
        account_number: accountNumber,
        // Per-transaction transaction_charge (standard 6%) overrides this; it is a safety net.
        percentage_charge: NEW_MODEL_COMMISSION_PCT,
        ...(contactEmail ? { primary_contact_email: contactEmail } : {}),
      };
      const sub = existing?.paystack_subaccount_code
        ? await updateSubaccount(existing.paystack_subaccount_code, payload)
        : await createSubaccount(payload);
      code = sub?.subaccount_code || existing?.paystack_subaccount_code;
      if (!code) throw new Error('Paystack did not return a subaccount code');
    }

    const now = new Date().toISOString();
    const row = {
      agent_id: agentId, provider: 'paystack', paystack_subaccount_code: code, settlement_currency: currency,
      verified_at: now, verified_by: String(req.superadmin?.id ?? ''), updated_at: now,
    };
    const { error } = existing
      ? await supabaseAdmin.from('agency_payout_accounts').update(row).eq('id', existing.id)
      : await supabaseAdmin.from('agency_payout_accounts').insert(row);
    if (error) throw error;

    await audit(req, linkCode ? 'PAYSTACK_SUBACCOUNT_LINKED' : existing ? 'PAYSTACK_SUBACCOUNT_UPDATED' : 'PAYSTACK_SUBACCOUNT_CREATED', agentId, `${code} (${currency})`);
    return res.json({ success: true, data: { agentId, currency, subaccountCode: code } });
  } catch (err) {
    console.error('[paystack] subaccount save failed:', err.message, err.details ? JSON.stringify(err.details) : '');
    await audit(req, 'PAYSTACK_SUBACCOUNT_UPSERT', agentId, '', 'failed', err.message);
    return res.status(err.status || 500).json({ success: false, message: err.message || 'Failed to save subaccount' });
  }
};
