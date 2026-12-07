// jobs/safaricomPayout.job.js
// Runs automatic agency payouts every 5 minutes. Does nothing at all unless
// SAFARICOM_AUTO_PAYOUTS_ENABLED=true (see services/payments/payouts.service.js).
import cron from 'node-cron';
import logger from '../config/logger.js';
import { runPayouts } from '../services/payments/payouts.service.js';

let running = false;

export const runSafaricomPayouts = async () => {
  if (running) return;
  running = true;
  try {
    const s = await runPayouts();
    if (s.misconfigured) logger.error('[payouts] enabled but misconfigured', { missing: s.misconfigured });
    else if (s.sent || s.review) logger.info('[payouts] run complete', s);
  } catch (err) {
    logger.error('[payouts] run failed', { error: err.message });
  } finally {
    running = false;
  }
};

export const startSafaricomPayoutJob = () => {
  cron.schedule('*/5 * * * *', runSafaricomPayouts);
};
