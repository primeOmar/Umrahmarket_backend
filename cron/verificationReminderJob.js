
import cron from 'node-cron';
import { supabaseAdmin } from '../config/supabase.js';
import { sendVerificationReminder } from '../services/agentVerification.service.js';
import logger from '../config/logger.js';
import { runRejectedDocumentReminders } from '../services/agentDocumentNotify.service.js';
import { runBankDetailsReminders, runBookingPassportReminders } from '../services/whatsappAutoNotify.service.js';

const MAX_REMINDERS = 5; // stop nagging after this many; surface to admin instead

export const runVerificationReminders = async () => {
  const cutoff = new Date(Date.now() - 48 * 60 * 60 * 1000).toISOString();

  // Pending, non-approved agents due for a reminder
  const { data: candidates, error } = await supabaseAdmin
    .from('profiles')
    .select('id, first_name, email, phone, reminder_count')
    .eq('role', 'agent')
    .eq('verification_status', 'pending')
    .eq('approved', false)
    .lte('last_reminder_sent_at', cutoff)
    .lt('reminder_count', MAX_REMINDERS);

  if (error) {
    logger.error('Verification reminder query failed', { error: error.message });
    return;
  }
  if (!candidates?.length) return;

  // Drop anyone who already has an agent_documents row (docs submitted,
  // even if not yet reviewed) — a single query for all candidate IDs.
  const ids = candidates.map((a) => a.id);
  const { data: submitted, error: docErr } = await supabaseAdmin
    .from('agent_documents')
    .select('user_id')
    .in('user_id', ids);

  if (docErr) {
    logger.error('agent_documents lookup failed during reminder run', { error: docErr.message });
    return;
  }

  const submittedIds = new Set((submitted || []).map((d) => d.user_id));
  const stillPending = candidates.filter((a) => !submittedIds.has(a.id));

  if (!stillPending.length) return;

  for (const agent of stillPending) {
    await sendVerificationReminder(
      { id: agent.id, firstName: agent.first_name, email: agent.email, phone: agent.phone, reminder_count: agent.reminder_count },
      supabaseAdmin,
    );
  }

  logger.info(`Sent verification reminders to ${stillPending.length} agent(s)`);
};

// Started from server.js. Opt-in with ENABLE_VERIFICATION_REMINDERS=true: when
// first turned on, agents with an old last_reminder_sent_at are reminded in the
// first hour (email + WhatsApp), up to MAX_REMINDERS each.
//   - every hour: agents who have uploaded nothing, 48h+ after the last reminder;
//   - daily 10:00 Nairobi: agents whose rejected documents are not replaced yet
//     (agent_documents_fix_reminder, every 3 days, at most 3 times).
export function startVerificationReminderJob() {
  if (process.env.ENABLE_VERIFICATION_REMINDERS !== 'true') {
    logger.info('[verificationReminderJob] disabled (set ENABLE_VERIFICATION_REMINDERS=true to enable)');
    return;
  }
  cron.schedule('0 * * * *', () => runVerificationReminders().catch((e) => logger.error('[verificationReminderJob] run failed', { error: e.message })));
  cron.schedule('0 10 * * *', () => runRejectedDocumentReminders().catch((e) => logger.error('[verificationReminderJob] rejected-docs run failed', { error: e.message })), { timezone: 'Africa/Nairobi' });
  logger.info('[verificationReminderJob] scheduled (hourly upload reminders, daily 10:00 rejected-document reminders)');
}
// WhatsApp-only daily reminders, on by default (WHATSAPP_REMINDERS_ENABLED=false
// turns them off). Each is skipped while its template is not live, and each
// person gets at most 3 (every 3 days):
//   - verified agencies with no bank account     → agent_bank_details_request
//   - paid bookings still missing passports      → booking_passport_reminder
export function startWhatsAppReminderJob() {
  if (process.env.WHATSAPP_REMINDERS_ENABLED === 'false') {
    logger.info('[whatsappReminders] disabled (WHATSAPP_REMINDERS_ENABLED=false)');
    return;
  }
  cron.schedule('30 10 * * *', async () => {
    for (const [name, run] of [['bank details', runBankDetailsReminders], ['passports', runBookingPassportReminders]]) {
      try { await run(); } catch (e) { logger.error(`[whatsappReminders] ${name} run failed`, { error: e.message }); }
    }
  }, { timezone: 'Africa/Nairobi' });
  logger.info('[whatsappReminders] scheduled (daily 10:30 Nairobi: bank details, passports)');
}
