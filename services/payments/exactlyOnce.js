// services/payments/exactlyOnce.js
// Exactly-once confirmation for NEW providers' payments: the same mechanism as
// the PesaPal race fix (D7) in Cardcontroller.js, shared by Paystack and the
// Safaricom new model. The SUCCESS transition is a conditional UPDATE: one
// caller wins, and only the winner creates the booking and sends notifications.
import { supabaseAdmin } from '../../config/supabase.js';

export const BOOKING_SELECT_FULL =
  'id, status, amount_paid, confirmed_at, travelers, traveler_count, package:package_id(id, name, price, image_urls, duration, created_by, agent_name)';

/** Atomically PENDING/FAILED → SUCCESS. Returns true only for the caller that made the transition. */
export async function claimSuccess(paymentId, fields) {
  const { data, error } = await supabaseAdmin
    .from('payments')
    .update({ ...fields, status: 'SUCCESS' })
    .eq('id', paymentId)
    .neq('status', 'SUCCESS')
    .select('id');
  if (error) throw error;
  return (data?.length ?? 0) > 0;
}

/** Mark FAILED unless another path already confirmed it. Returns true if marked. */
export async function markFailedUnlessSucceeded(paymentId, resultDesc) {
  const { data, error } = await supabaseAdmin
    .from('payments')
    .update({ status: 'FAILED', result_desc: resultDesc })
    .eq('id', paymentId)
    .neq('status', 'SUCCESS')
    .select('id');
  if (error) throw error;
  return (data?.length ?? 0) > 0;
}

export async function findBooking(paymentId, select = BOOKING_SELECT_FULL) {
  const { data } = await supabaseAdmin
    .from('bookings')
    .select(select)
    .eq('payment_id', paymentId)
    .order('created_at', { ascending: true })
    .limit(1);
  return data?.[0] ?? null;
}

export async function waitForBooking(paymentId, select = BOOKING_SELECT_FULL, { attempts = 8, delayMs = 250 } = {}) {
  for (let i = 0; i < attempts; i++) {
    const booking = await findBooking(paymentId, select);
    if (booking || i === attempts - 1) return booking;
    await new Promise((r) => setTimeout(r, delayMs));
  }
  return null;
}

export async function insertBookingOnce(row, select = BOOKING_SELECT_FULL) {
  const { data, error } = await supabaseAdmin.from('bookings').insert(row).select(select).single();
  if (!error) return { booking: data, created: true, error: null };
  if (error.code === '23505') {
    const existing = await findBooking(row.payment_id, select);
    if (existing) return { booking: existing, created: false, error: null };
  }
  return { booking: null, created: false, error };
}
