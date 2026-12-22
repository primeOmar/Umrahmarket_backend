// Settles M-Pesa booking payments whose callback was missed or could not be
// confirmed when it arrived.
import cron from 'node-cron';
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { queryStkOutcome } from '../services/mpesaConfirmation.service.js';
import { settleMpesaPayment } from '../controllers/mpesaController.js';

const MIN_AGE_MS = 120_000;
const MAX_AGE_MS = 24 * 3600e3;
let running = false;

export const runMpesaReconcile = async () => {
  if (running) return;
  running = true;
  try {
    const now = Date.now();
    const { data, error } = await supabaseAdmin
      .from('payments')
      .select('id, user_id, package_id, amount_kes, status, mpesa_ref, checkout_request_id, travelers, traveler_count')
      .eq('method', 'MPESA')
      .eq('status', 'PENDING')
      .not('checkout_request_id', 'is', null)
      .gte('created_at', new Date(now - MAX_AGE_MS).toISOString())
      .lte('created_at', new Date(now - MIN_AGE_MS).toISOString())
      .order('created_at', { ascending: false })
      .limit(30);
    if (error) throw error;

    for (const payment of data || []) {
      try {
        await settleMpesaPayment(payment, await queryStkOutcome(payment.checkout_request_id));
      } catch (err) {
        logger.error('[mpesa-reconcile] could not settle', { paymentId: payment.id, error: err.message });
      }
    }
  } catch (err) {
    logger.error('[mpesa-reconcile] run failed', { error: err.message });
  } finally {
    running = false;
  }
};

export const startMpesaReconcileJob = () => {
  cron.schedule('1-59/3 * * * *', runMpesaReconcile);
};
