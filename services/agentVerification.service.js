import { resolveTemplateSid } from './whatsappTemplateSids.js';
import twilio from 'twilio';
import nodemailer from 'nodemailer';
import logger from '../config/logger.js';
import { resolveWhatsAppSender } from './twilioWhatsApp.config.js';

// A misconfigured SID must not crash the whole server at boot; WhatsApp just stays disabled.
let twilioClient = null;
try {
  twilioClient = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);
} catch (err) {
  logger.error('Twilio disabled — invalid credentials (TWILIO_ACCOUNT_SID must start with "AC")', { error: err.message });
}
// Normalised so "+1737…" and "whatsapp:+1737…" both work (Twilio error 21910 otherwise).
const WHATSAPP_SENDER = resolveWhatsAppSender();

// Reuses the same Zoho SMTP credentials as the rest of the app's email
// (issueVerificationEmail / sendVerificationEmail). If email.service.js
// already exports a shared transporter, swap this for that import instead
// of creating a second connection pool.
const mailer = nodemailer.createTransport({
  host: process.env.ZOHO_SMTP_HOST,
  port: 465,
  secure: true,
  auth: { user: process.env.ZOHO_SMTP_USER, pass: process.env.ZOHO_SMTP_PASS },
});

const toWhatsAppNumber = (phone) => {
  if (!phone) return null;
  const digits = String(phone).replace(/[^\d+]/g, '');
  return `whatsapp:${digits.startsWith('+') ? digits : '+' + digits}`;
};

const sendWhatsApp = async (phone, contentSid, variables) => {
  if (!contentSid) return { sent: false, reason: 'template_not_configured' };
  const to = toWhatsAppNumber(phone);
  if (!to) {
    logger.warn('Skipping WhatsApp notification — agent has no phone on file', { variables });
    return { sent: false, reason: 'no_phone' };
  }
  if (!twilioClient || !WHATSAPP_SENDER.ok) return { sent: false, reason: 'twilio_not_configured' };
  try {
    await twilioClient.messages.create({
      ...WHATSAPP_SENDER.params,
      to,
      contentSid,
      contentVariables: JSON.stringify(variables),
    });
    return { sent: true };
  } catch (err) {
    logger.error('WhatsApp verification notification failed', { error: err.message, to });
    return { sent: false, reason: err.message };
  }
};

const verificationEmailHtml = (firstName, isFollowUp) => {
  const heading = isFollowUp
    ? 'Reminder: Verification Documents Pending'
    : 'Welcome — Please Upload Your Verification Documents';
  const body = isFollowUp
    ? `Hi ${firstName}, we still haven't received your verification documents. Please upload them to activate your agent account fully.`
    : `Hi ${firstName}, welcome to UmrahMarket. To start listing packages, please upload your verification documents (Certificate of Incorporation, Tourism License, and KRAPIN).`;

  return `
    <div style="font-family:Arial,sans-serif;max-width:600px;margin:auto">
      <h2 style="color:#065f46">${heading}</h2>
      <p>${body}</p>
      <a href="${process.env.FRONTEND_URL || process.env.APP_URL}/agent/dashboard"
         style="display:inline-block;background:#065f46;color:#fff;padding:12px 24px;
                border-radius:6px;text-decoration:none;margin-top:12px">
        Upload Documents
      </a>
    </div>`;
};

const sendVerificationEmail = async (to, firstName, isFollowUp) => {
  try {
    await mailer.sendMail({
      from: `"UmrahMarket" <${process.env.ZOHO_SMTP_USER}>`,
      to,
      subject: isFollowUp
        ? 'Reminder: Complete Your Agent Verification'
        : 'Welcome to UmrahMarket — Upload Your Documents',
      html: verificationEmailHtml(firstName, isFollowUp),
    });
    return { sent: true };
  } catch (err) {
    logger.error('Verification email notification failed', { error: err.message, to });
    return { sent: false, reason: err.message };
  }
};

/**
 * Called from task_routes.js when a task is assigned to a superadmin/task
 * team member. Fire-and-forget — never blocks or fails the task-creation
 * response. Requires TWILIO_TEMPLATE_TASK_ASSIGNED_SID to be an approved
 * WhatsApp content template with two variables: {1: name, 2: taskTitle}.
 */
export const sendTaskAssignedWhatsApp = async (phone, fullNameOrUsername, taskTitle) => {
  const contentSid = resolveTemplateSid('TWILIO_TEMPLATE_TASK_ASSIGNED_SID') || '';
  if (!/^HX[0-9a-f]{32}$/i.test(contentSid)) {
    logger.warn('[taskWhatsApp] TWILIO_TEMPLATE_TASK_ASSIGNED_SID missing/invalid (must be an approved HX… content SID)');
    return { sent: false, reason: 'template_not_configured' };
  }
  // Twilio content variables must be non-empty strings without newlines;
  // WhatsApp also rejects very long variable values.
  const clean = (v, max) => String(v || '').replace(/\s+/g, ' ').trim().slice(0, max) || '-';
  return sendWhatsApp(phone, contentSid, {
    1: clean(fullNameOrUsername, 60),
    2: clean(taskTitle, 200),
  });
};

/**
 * Called once, right after a new agent's profile row is created.
 * Fire-and-forget — must never block or fail the registration response.
 */
export const notifyNewAgent = async ({ id, firstName, email, phone }, supabaseAdmin) => {
  try {
    await Promise.all([
      sendWhatsApp(phone, resolveTemplateSid('TWILIO_TEMPLATE_WELCOME_SID'), { 1: firstName }),
      sendVerificationEmail(email, firstName, false),
    ]);

    const { error } = await supabaseAdmin
      .from('profiles')
      .update({ last_reminder_sent_at: new Date().toISOString(), reminder_count: 1 })
      .eq('id', id);

    if (error) {
      logger.error('Failed to record initial verification reminder timestamp', { error: error.message, userId: id });
    }
  } catch (err) {
    logger.error('notifyNewAgent failed', { error: err.message, userId: id });
  }
};

/**
 * Called by cron/verificationReminderJob.js for each agent whose 48hr
 * window has elapsed with no agent_documents row yet.
 */
export const sendVerificationReminder = async ({ id, firstName, email, phone, reminder_count }, supabaseAdmin) => {
  try {
    await Promise.all([
      sendWhatsApp(phone, resolveTemplateSid('TWILIO_TEMPLATE_REMINDER_SID'), { 1: firstName }),
      sendVerificationEmail(email, firstName, true),
    ]);

    const { error } = await supabaseAdmin
      .from('profiles')
      .update({
        last_reminder_sent_at: new Date().toISOString(),
        reminder_count: (reminder_count || 0) + 1,
      })
      .eq('id', id);

    if (error) {
      logger.error('Failed to update reminder count', { error: error.message, userId: id });
    }
  } catch (err) {
    logger.error('sendVerificationReminder failed', { error: err.message, userId: id });
  }
};