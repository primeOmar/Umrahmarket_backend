// services/payments/payouts.service.js
// Automatic agency payouts for Safaricom-model bookings (PAYMENTS_MASTER_PLAN.md §10).
//
//   payment SUCCESS → payout_request QUEUED (not_before = now + hold window)
//   job (every few minutes) → pre-flight checks → exactly-once claim → B2B/B2C
//   ResultURL → SETTLED (agency paid) or ADMIN_REVIEW
//
// Safety rules:
//   • OFF unless SAFARICOM_AUTO_PAYOUTS_ENABLED=true (kill switch: unset it).
//   • One payout per payment (unique idempotency_key = payout:<payment_id>).
//   • Amount is the frozen snapshot's expected_settlement, never recomputed.
//   • Any doubt (error, timeout, failed result, failed check) → ADMIN_REVIEW.
//     Nothing is ever re-sent automatically, so an agency cannot be paid twice.
//
// Defaults (D4, owner-confirmed 2026-12-07): NO hold, so a payout goes out on
// the next job run after the payment is confirmed (set SAFARICOM_PAYOUT_HOLD_HOURS
// to add one). B2B to the agency's Paybill/Till (B2C only for phone accounts),
// admin review above KES 500,000.
import { supabaseAdmin } from '../../config/supabase.js';
import { sendB2B, sendB2C, missingPayoutEnv } from './daraja.disbursement.js';

export const payoutConfig = () => ({
  enabled: String(process.env.SAFARICOM_AUTO_PAYOUTS_ENABLED || '').toLowerCase() === 'true',
  holdHours: Number(process.env.SAFARICOM_PAYOUT_HOLD_HOURS || 0),
  reviewAboveKes: Number(process.env.SAFARICOM_PAYOUT_REVIEW_ABOVE_KES ?? 500000),
  batchSize: 20,
});

const nowIso = () => new Date().toISOString();

async function setPayout(id, fields, { fromStatus } = {}) {
  let q = supabaseAdmin.from('payout_requests').update({ ...fields, updated_at: nowIso() }).eq('id', id);
  if (fromStatus) q = q.eq('status', fromStatus);
  const { data, error } = await q.select('id');
  if (error) throw error;
  return (data?.length ?? 0) > 0;
}

const toReview = (id, reason, fromStatus) => setPayout(id, { status: 'ADMIN_REVIEW', review_reason: reason }, { fromStatus });

/** Agency payout destination for M-Pesa, if one is verified. */
export async function findMpesaPayoutAccount(agentId) {
  const { data } = await supabaseAdmin
    .from('agency_payout_accounts')
    .select('id, mpesa_channel, mpesa_number, mpesa_account_ref, verified_at')
    .eq('agent_id', agentId)
    .eq('provider', 'safaricom')
    .not('verified_at', 'is', null)
    .limit(1);
  return data?.[0] ?? null;
}

export const channelFor = (account) => (
  account?.mpesa_channel === 'PHONE' ? 'B2C' : account?.mpesa_channel === 'TILL' ? 'B2B_TILL' : 'B2B_PAYBILL'
);

/**
 * Queue the payout for a confirmed Safaricom-model payment. Idempotent.
 * @param {{ paymentId, agentId, financials:{expectedSettlement, disbursementFee} }} p
 */
export async function queuePayout({ paymentId, agentId, financials }) {
  const cfg = payoutConfig();
  const account = await findMpesaPayoutAccount(agentId);
  const row = {
    payment_id: paymentId,
    provider: 'safaricom',
    channel: channelFor(account),
    amount: financials.expectedSettlement,
    fee: financials.disbursementFee ?? 0,
    status: account ? 'QUEUED' : 'ADMIN_REVIEW',
    review_reason: account ? null : 'NO_VERIFIED_PAYOUT_ACCOUNT',
    idempotency_key: `payout:${paymentId}`,
    not_before: new Date(Date.now() + cfg.holdHours * 3600e3).toISOString(),
  };
  const { error } = await supabaseAdmin
    .from('payout_requests')
    .upsert(row, { onConflict: 'idempotency_key', ignoreDuplicates: true });
  if (error) throw error;
  await supabaseAdmin.from('payment_financials')
    .update({ settlement_status: row.status === 'QUEUED' ? 'QUEUED' : 'ADMIN_REVIEW' })
    .eq('payment_id', paymentId);
  return row;
}

/** Pre-flight checks. Returns null when OK, else the reason for admin review. */
async function preflight(payout, cfg) {
  const { data: payment } = await supabaseAdmin
    .from('payments').select('id, status, package:packages(created_by)').eq('id', payout.payment_id).maybeSingle();
  if (!payment || payment.status !== 'SUCCESS') return 'PAYMENT_NOT_SUCCESSFUL';

  const { data: booking } = await supabaseAdmin
    .from('bookings').select('id, status').eq('payment_id', payout.payment_id).limit(1);
  if (!booking?.[0]) return 'NO_BOOKING';
  if (['cancelled', 'refunded'].includes(String(booking[0].status).toLowerCase())) return 'BOOKING_CANCELLED';

  const { data: fin } = await supabaseAdmin
    .from('payment_financials').select('expected_settlement, provider').eq('payment_id', payout.payment_id).maybeSingle();
  if (!fin || fin.provider !== 'safaricom') return 'NO_FINANCIAL_SNAPSHOT';
  if (Number(fin.expected_settlement) !== Number(payout.amount)) return 'AMOUNT_DIFFERS_FROM_SNAPSHOT';
  if (!(Number(payout.amount) > 0)) return 'INVALID_AMOUNT';

  if (!payout.approved_by && Number(payout.amount) > cfg.reviewAboveKes) return `ABOVE_REVIEW_LIMIT_${cfg.reviewAboveKes}`;

  const account = await findMpesaPayoutAccount(payment.package?.created_by);
  if (!account) return 'NO_VERIFIED_PAYOUT_ACCOUNT';
  if (channelFor(account) !== payout.channel) return 'PAYOUT_ACCOUNT_CHANGED';

  const { data: dupes } = await supabaseAdmin
    .from('payout_requests').select('id').eq('payment_id', payout.payment_id).in('status', ['SENT', 'SETTLED']);
  if ((dupes || []).some((d) => d.id !== payout.id)) return 'ALREADY_PAID_OR_IN_FLIGHT';

  return { account };
}

/** One pass of the payout job. Returns a summary. Safe to run concurrently. */
export async function runPayouts({ now = new Date() } = {}) {
  const cfg = payoutConfig();
  const summary = { enabled: cfg.enabled, sent: 0, review: 0, skipped: 0 };
  if (!cfg.enabled) return summary;
  const missing = missingPayoutEnv();
  if (missing.length) return { ...summary, misconfigured: missing };

  const { data: due } = await supabaseAdmin
    .from('payout_requests')
    .select('*')
    .eq('status', 'QUEUED')
    .lte('not_before', now.toISOString())
    .order('not_before', { ascending: true })
    .limit(cfg.batchSize);

  for (const payout of due || []) {
    const check = await preflight(payout, cfg);
    if (typeof check === 'string') {
      if (await toReview(payout.id, check, 'QUEUED')) summary.review++;
      continue;
    }
    // Exactly once: only the worker that moves QUEUED → SENT may call Safaricom.
    const claimed = await setPayout(payout.id, { status: 'SENT', attempts: (payout.attempts || 0) + 1 }, { fromStatus: 'QUEUED' });
    if (!claimed) { summary.skipped++; continue; }

    const originatorId = `UMP-${payout.id}`;
    try {
      const { account } = check;
      const remarks = `UmrahMarket settlement ${payout.payment_id.slice(0, 8)}`;
      const r = payout.channel === 'B2C'
        ? await sendB2C({ amount: payout.amount, phone: account.mpesa_number, remarks, originatorId })
        : await sendB2B({ amount: payout.amount, channel: payout.channel, partyB: account.mpesa_number, accountRef: account.mpesa_account_ref, remarks, originatorId });
      await setPayout(payout.id, {
        conversation_id: r.conversationId,
        originator_conversation_id: r.originatorConversationId || originatorId,
      });
      await supabaseAdmin.from('payment_financials').update({ settlement_status: 'SENT' }).eq('payment_id', payout.payment_id);
      summary.sent++;
    } catch (err) {
      // Unknown whether Safaricom acted on it: never resend automatically.
      await setPayout(payout.id, {
        status: 'ADMIN_REVIEW',
        originator_conversation_id: originatorId,
        review_reason: `SEND_ERROR: ${String(err.message).slice(0, 200)}`,
        raw_result: err.daraja ?? null,
      });
      summary.review++;
    }
  }
  return summary;
}

const resultParams = (result) => Object.fromEntries(
  (result?.ResultParameters?.ResultParameter || []).map((p) => [p.Key, p.Value]),
);

async function findPayoutForResult(result) {
  const ids = [result?.OriginatorConversationID, result?.ConversationID].filter(Boolean);
  for (const [col, val] of [['originator_conversation_id', ids[0]], ['conversation_id', result?.ConversationID]]) {
    if (!val) continue;
    const { data } = await supabaseAdmin.from('payout_requests').select('*').eq(col, val).limit(1);
    if (data?.[0]) return data[0];
  }
  return null;
}

/** Safaricom ResultURL body: { Result: {...} }. Returns what happened, for logging/tests. */
export async function handlePayoutResult(body) {
  const result = body?.Result;
  if (!result) return 'IGNORED';
  const payout = await findPayoutForResult(result);
  if (!payout) return 'UNKNOWN_PAYOUT';
  if (payout.status === 'SETTLED') return 'DUPLICATE';

  const code = String(result.ResultCode);
  if (code === '0') {
    const params = resultParams(result);
    const settledAt = nowIso();
    const moved = await setPayout(payout.id, {
      status: 'SETTLED',
      result_code: code,
      result_desc: result.ResultDesc ?? null,
      transaction_receipt: result.TransactionID ?? params.TransactionReceipt ?? null,
      raw_result: body,
    });
    if (!moved) return 'DUPLICATE';
    await supabaseAdmin.from('payment_financials').update({
      settlement_status: 'SETTLED',
      actual_settlement: Number(params.TransactionAmount ?? params.Amount ?? payout.amount),
      settlement_reference: result.TransactionID ?? null,
      settled_at: settledAt,
    }).eq('payment_id', payout.payment_id);
    // Keep the existing accounting screens in step (they read payments.disbursed).
    await supabaseAdmin.from('payments')
      .update({ disbursed: true, disbursed_at: settledAt, disbursed_by: 'auto:safaricom' })
      .eq('id', payout.payment_id).eq('disbursed', false);
    return 'SETTLED';
  }

  await setPayout(payout.id, {
    status: 'ADMIN_REVIEW',
    result_code: code,
    result_desc: result.ResultDesc ?? null,
    review_reason: `RESULT_FAILED_${code}`,
    raw_result: body,
  });
  await supabaseAdmin.from('payment_financials').update({ settlement_status: 'FAILED' }).eq('payment_id', payout.payment_id);
  return 'FAILED';
}

/** Safaricom QueueTimeOutURL: the outcome is unknown, so a human checks before any resend. */
export async function handlePayoutTimeout(body) {
  const payout = await findPayoutForResult(body?.Result || body);
  if (!payout || payout.status === 'SETTLED') return 'IGNORED';
  await setPayout(payout.id, { status: 'ADMIN_REVIEW', review_reason: 'TIMEOUT_CHECK_TRANSACTION_STATUS', raw_result: body });
  return 'REVIEW';
}

// Review reasons where Safaricom MAY already have paid: re-sending needs explicit
// confirmation (checked in the M-Pesa org portal / Transaction Status) that it didn't.
const UNCERTAIN = /^(SEND_ERROR|TIMEOUT|RESULT_FAILED)/;

/**
 * Admin: release a payout from review (e.g. above the limit) to be sent by the next run.
 * Returns { ok, reason? }.
 */
export async function approvePayout(id, adminId, { confirmedNotPaid = false } = {}) {
  const { data } = await supabaseAdmin.from('payout_requests').select('status, review_reason').eq('id', id).maybeSingle();
  if (!data) return { ok: false, reason: 'NOT_FOUND' };
  if (data.status !== 'ADMIN_REVIEW') return { ok: false, reason: 'NOT_IN_REVIEW' };
  if (UNCERTAIN.test(data.review_reason || '') && !confirmedNotPaid) {
    return { ok: false, reason: 'CONFIRM_NOT_PAID_REQUIRED' };
  }
  const ok = await setPayout(id, {
    status: 'QUEUED', approved_by: String(adminId), approved_at: nowIso(), review_reason: null, not_before: nowIso(),
  }, { fromStatus: 'ADMIN_REVIEW' });
  return ok ? { ok: true } : { ok: false, reason: 'NOT_IN_REVIEW' };
}

export async function cancelPayout(id, adminId, reason) {
  const { data, error } = await supabaseAdmin.from('payout_requests')
    .update({ status: 'CANCELLED', review_reason: `CANCELLED by ${adminId}: ${reason || ''}`.slice(0, 250), updated_at: nowIso() })
    .eq('id', id).in('status', ['QUEUED', 'HELD', 'ADMIN_REVIEW']).select('id');
  if (error) throw error;
  return (data?.length ?? 0) > 0;
}
