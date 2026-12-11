// jobs/depositPlans.job.js
// Package deposit plans:
//   every 5 min  → confirm deposits whose webhook / return page never arrived
//   daily 09:00  → plans past their deadline become OVERDUE (money kept),
//                  then payment reminders (email + WhatsApp + in-app)
// Runs whether or not DEPOSIT_PLANS_ENABLED is set: plans that already exist
// must keep settling and reminding. Times are Nairobi.
import cron from 'node-cron';
import logger from '../config/logger.js';
import { reconcilePending, markOverdue, sendDueReminders } from '../services/payments/depositPlans.service.js';

let reconciling = false;
let daily = false;

export async function runDepositReconcile() {
  if (reconciling || (!process.env.PAYSTACK_SECRET_KEY && !process.env.MPESA_CONSUMER_KEY)) return;
  reconciling = true;
  try {
    const n = await reconcilePending();
    if (n) logger.info('[deposit-plans] reconciled deposits', { settled: n });
  } catch (err) {
    if (!/deposit_plan/.test(err?.message || '')) logger.error('[deposit-plans] reconcile run failed', { error: err.message });
  } finally {
    reconciling = false;
  }
}

export async function runDepositDaily() {
  if (daily) return;
  daily = true;
  try {
    const overdue = await markOverdue();
    const reminded = await sendDueReminders();
    logger.info('[deposit-plans] daily run', { overdue, reminded });
  } catch (err) {
    logger.error('[deposit-plans] daily run failed', { error: err.message });
  } finally {
    daily = false;
  }
}

export function startDepositPlansJob() {
  cron.schedule('*/5 * * * *', runDepositReconcile);
  const schedule = process.env.DEPOSIT_PLAN_REMINDER_CRON || '0 9 * * *';
  if (!cron.validate(schedule)) {
    logger.error('[deposit-plans] invalid DEPOSIT_PLAN_REMINDER_CRON', { schedule });
    return;
  }
  cron.schedule(schedule, runDepositDaily, { timezone: 'Africa/Nairobi' });
}
