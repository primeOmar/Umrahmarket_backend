// services/packageSuspension.service.js
// Superadmin suspends a package with a reason → status 'Suspended'.
//   • Every listing, package page and checkout (PesaPal, Paystack, M-Pesa,
//     pay in bits) only accepts Active packages, so a suspended package is
//     hidden and cannot be booked. Existing bookings are not touched.
//   • The agent is emailed the reason, and sees a pop-up on their next login
//     (suspension_seen_at is null until they acknowledge it), plus a banner
//     on the package until the suspension is lifted.
//   • When the agent edits the package (or says the changes are done),
//     suspension_changes_at is set: the package shows as "ready for review"
//     in Superadmin → Packages (count on the menu). No email.
//   • Superadmin accepts the changes (lifts the suspension) → the previous
//     status comes back (Active / Scheduled / Draft) and the agent is emailed;
//     or asks for more changes → new reason, emailed + pop-up again.
// Migration: sql/2026-12-12_package_suspension.sql.
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { sendBrandedEmail, escapeEmailHtml as esc } from './email.service.js';
import { notifyProfile } from './whatsappNotify.js';

export const SUSPENDED = 'Suspended';
export const REASON_MIN = 10;
export const REASON_MAX = 1000;
// 'Approved' = private custom-offer package: lifting must not make it public.
const RESTORABLE = ['Active', 'Scheduled', 'Draft', 'Inactive', 'Approved'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SUSPENSION_FIELDS = 'id, name, status, created_by, agent_name, suspension_reason, suspended_at, suspended_by, suspended_prev_status, suspension_seen_at, suspension_changes_at';

export class SuspensionError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const frontendUrl = () => (process.env.FRONTEND_URL || 'https://umrahmarket.net').replace(/\/$/, '');
const agentPackagesUrl = () => `${frontendUrl()}/agent/dashboard?tab=packages`;
const isMissingColumn = (e) => e?.code === '42703' || /suspen/i.test(e?.message || '') && /column|schema cache/i.test(e?.message || '');

/** Clean the reason: plain text, collapsed blank lines, length-checked. */
export function cleanReason(raw) {
  const text = String(raw ?? '')
    .replace(/<[^>]*>/g, '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  if (text.length < REASON_MIN) throw new SuspensionError(422, `Please give a reason of at least ${REASON_MIN} characters so the agent knows what to fix.`, 'REASON_REQUIRED');
  if (text.length > REASON_MAX) throw new SuspensionError(422, `Keep the reason under ${REASON_MAX} characters.`, 'REASON_TOO_LONG');
  return text;
}

async function loadPackage(packageId) {
  if (!UUID_RE.test(String(packageId || ''))) throw new SuspensionError(400, 'Invalid package id', 'INVALID_ID');
  const { data, error } = await supabaseAdmin.from('packages').select(SUSPENSION_FIELDS).eq('id', packageId).maybeSingle();
  if (error) {
    if (isMissingColumn(error)) throw new SuspensionError(503, 'Run sql/2026-12-12_package_suspension.sql in Supabase first.', 'MIGRATION_REQUIRED');
    throw error;
  }
  if (!data) throw new SuspensionError(404, 'Package not found', 'NOT_FOUND');
  return data;
}

async function loadAgent(agentId) {
  if (!agentId) return null;
  const { data } = await supabaseAdmin.from('profiles')
    .select('id, first_name, last_name, email, phone, agent_number').eq('id', agentId).maybeSingle();
  return data ?? null;
}

// ── Email ───────────────────────────────────────────────────────────────────
const P = (html) => `<p style="margin:0 0 14px;font-size:14px;line-height:22px;color:#475467;">${html}</p>`;
const H1 = (t) => `<h1 style="margin:0 0 12px;font-size:20px;font-weight:700;color:#101828;">${esc(t)}</h1>`;
const BOX = (title, body, tone) => {
  const c = tone === 'green' ? ['#ecfdf3', '#abefc6', '#067647'] : ['#fef2f2', '#fecaca', '#991b1b'];
  return `<div style="margin:16px 0;padding:14px 16px;background:${c[0]};border:1px solid ${c[1]};border-radius:12px;">
    <p style="margin:0 0 6px;font-size:14px;font-weight:700;color:${c[2]};">${esc(title)}</p>
    <p style="margin:0;font-size:13px;line-height:20px;color:${c[2]};white-space:pre-line;">${esc(body)}</p></div>`;
};
const BUTTON = (href, label) => `
  <table role="presentation" cellpadding="0" cellspacing="0" style="margin:8px 0 4px;"><tr><td style="border-radius:10px;background:#0f9f6e;">
    <a href="${href}" style="display:inline-block;padding:12px 26px;font-size:14px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:10px;">${esc(label)}</a>
  </td></tr></table>`;
const nameOf = (a) => (a ? `${a.first_name || ''} ${a.last_name || ''}`.trim() : '') || 'there';

async function safeSend(mail, what) {
  if (!mail.to) { logger.warn(`[package-suspension] ${what}: no email address`); return false; }
  try {
    await sendBrandedEmail(mail);
    return true;
  } catch (err) {
    logger.error(`[package-suspension] ${what} email failed`, { error: err.message });
    return false;
  }
}

export function suspensionEmail(agent, pkg, reason) {
  return {
    to: agent?.email,
    subject: `Your package "${pkg.name}" has been suspended`,
    preheader: 'It is hidden from pilgrims until the changes are made.',
    bodyHtml: `
      ${H1('Your package has been suspended')}
      ${P(`Assalamu Alaikum ${esc(nameOf(agent))},`)}
      ${P(`Your package <strong>${esc(pkg.name)}</strong> has been suspended by Umrah Market. It is hidden from pilgrims and cannot be booked until the issue below is addressed.`)}
      ${BOX('Reason', reason)}
      ${P('Please edit the package to fix this. When you save your changes we are notified and will review it. Bookings you already have are not affected.')}
      ${BUTTON(agentPackagesUrl(), 'Open my packages')}
      ${P('Questions? Reply to this email or contact info@umrahmarket.net.')}
    `,
    text: `Assalamu Alaikum ${nameOf(agent)},\n\nYour package "${pkg.name}" has been suspended by Umrah Market. It is hidden from pilgrims and cannot be booked until the issue below is addressed.\n\nReason:\n${reason}\n\nPlease edit the package to fix this. When you save your changes we are notified and will review it. Bookings you already have are not affected.\n\n${agentPackagesUrl()}\n\nUmrah Market`,
  };
}

function liftedEmail(agent, pkg, status) {
  const live = status === 'Active';
  return {
    to: agent?.email,
    subject: `Your package "${pkg.name}" is ${live ? 'live again' : 'no longer suspended'}`,
    preheader: 'The suspension has been lifted.',
    bodyHtml: `
      ${H1('Suspension lifted')}
      ${P(`Assalamu Alaikum ${esc(nameOf(agent))},`)}
      ${BOX('Thank you', `Your package "${pkg.name}" is no longer suspended.${live ? ' Pilgrims can see and book it again.' : ` Its status is back to ${status}.`}`, 'green')}
      ${BUTTON(agentPackagesUrl(), 'Open my packages')}
    `,
    text: `Assalamu Alaikum ${nameOf(agent)},\n\nYour package "${pkg.name}" is no longer suspended.${live ? ' Pilgrims can see and book it again.' : ` Its status is back to ${status}.`}\n\n${agentPackagesUrl()}\n\nUmrah Market`,
  };
}

function moreChangesEmail(agent, pkg, reason) {
  return {
    to: agent?.email,
    subject: `More changes needed: "${pkg.name}"`,
    preheader: 'Your package is still suspended.',
    bodyHtml: `
      ${H1('A few more changes are needed')}
      ${P(`Assalamu Alaikum ${esc(nameOf(agent))},`)}
      ${P(`Thank you for updating <strong>${esc(pkg.name)}</strong>. It is still suspended because of the following:`)}
      ${BOX('What to change', reason)}
      ${P('Edit the package again; when you save, we review it.')}
      ${BUTTON(agentPackagesUrl(), 'Open my packages')}
    `,
    text: `Assalamu Alaikum ${nameOf(agent)},\n\nThank you for updating "${pkg.name}". It is still suspended because of the following:\n\n${reason}\n\nEdit the package again; when you save, we review it.\n\n${agentPackagesUrl()}\n\nUmrah Market`,
  };
}

// ── Actions ─────────────────────────────────────────────────────────────────
/** Superadmin: suspend. Returns { package, emailed }. */
export async function suspendPackage({ packageId, reason, superadminId, send = safeSend }) {
  const text = cleanReason(reason);
  const pkg = await loadPackage(packageId);
  if (pkg.status === SUSPENDED) throw new SuspensionError(409, 'This package is already suspended.', 'ALREADY_SUSPENDED');

  const now = new Date().toISOString();
  const { data, error } = await supabaseAdmin.from('packages')
    .update({
      status: SUSPENDED,
      suspended_prev_status: pkg.status,
      suspension_reason: text,
      suspended_at: now,
      suspended_by: String(superadminId ?? ''),
      suspension_seen_at: null,
      suspension_changes_at: null,
      updated_at: now,
    })
    .eq('id', pkg.id).neq('status', SUSPENDED)
    .select(SUSPENSION_FIELDS);
  if (error) {
    if (error.code === '23514') throw new SuspensionError(503, 'Run sql/2026-12-12_package_suspension.sql in Supabase first (status check).', 'MIGRATION_REQUIRED');
    throw error;
  }
  if (!data?.length) throw new SuspensionError(409, 'This package is already suspended.', 'ALREADY_SUSPENDED');

  const agent = await loadAgent(pkg.created_by);
  const emailed = await send(suspensionEmail(agent, pkg, text), 'suspension');
  await notifyProfile('agent_package_suspended', agent?.id, { name: agent?.first_name || 'there', package: pkg.name || 'your package', reason: text });
  return { package: data[0], emailed };
}

/** Superadmin: lift. Restores the status the package had before. */
export async function liftSuspension({ packageId, send = safeSend }) {
  const pkg = await loadPackage(packageId);
  if (pkg.status !== SUSPENDED) throw new SuspensionError(409, 'This package is not suspended.', 'NOT_SUSPENDED');
  const status = RESTORABLE.includes(pkg.suspended_prev_status) ? pkg.suspended_prev_status : 'Active';
  const now = new Date().toISOString();
  const { data, error } = await supabaseAdmin.from('packages')
    .update({
      status,
      suspended_prev_status: null,
      suspension_reason: null,
      suspended_at: null,
      suspended_by: null,
      suspension_seen_at: null,
      suspension_changes_at: null,
      updated_at: now,
    })
    .eq('id', pkg.id).eq('status', SUSPENDED)
    .select(SUSPENSION_FIELDS);
  if (error) throw error;
  if (!data?.length) throw new SuspensionError(409, 'This package is not suspended.', 'NOT_SUSPENDED');

  const agent = await loadAgent(pkg.created_by);
  const emailed = await send(liftedEmail(agent, pkg, status), 'lifted');
  await notifyProfile('agent_package_restored', agent?.id, { name: agent?.first_name || 'there', package: pkg.name || 'your package' });
  return { package: data[0], status, emailed };
}

/**
 * Agent edited a suspended package (or pressed "I've made the changes"):
 * mark it ready for review. Superadmin sees it in Packages (no email).
 * No-op when the package is not suspended.
 */
export async function markChangesMade({ packageId, agentId }) {
  const pkg = await loadPackage(packageId);
  if (pkg.created_by !== agentId) throw new SuspensionError(403, 'This is not your package.', 'FORBIDDEN');
  if (pkg.status !== SUSPENDED) return { changed: false };
  const { error } = await supabaseAdmin.from('packages')
    .update({ suspension_changes_at: new Date().toISOString() })
    .eq('id', pkg.id).eq('status', SUSPENDED);
  if (error) throw error;
  return { changed: true };
}

/**
 * Superadmin: the agent's changes are not enough. New reason, review flag
 * cleared, agent emailed and shown the pop-up again. Stays suspended.
 */
export async function requestMoreChanges({ packageId, reason, superadminId, send = safeSend }) {
  const text = cleanReason(reason);
  const pkg = await loadPackage(packageId);
  if (pkg.status !== SUSPENDED) throw new SuspensionError(409, 'This package is not suspended.', 'NOT_SUSPENDED');
  const { data, error } = await supabaseAdmin.from('packages')
    .update({
      suspension_reason: text,
      suspended_by: String(superadminId ?? ''),
      suspension_seen_at: null,
      suspension_changes_at: null,
    })
    .eq('id', pkg.id).eq('status', SUSPENDED)
    .select(SUSPENSION_FIELDS);
  if (error) throw error;
  if (!data?.length) throw new SuspensionError(409, 'This package is not suspended.', 'NOT_SUSPENDED');
  const agent = await loadAgent(pkg.created_by);
  const emailed = await send(moreChangesEmail(agent, pkg, text), 'more changes');
  await notifyProfile('agent_package_suspended', agent?.id, { name: agent?.first_name || 'there', package: pkg.name || 'your package', reason: text });
  return { package: data[0], emailed };
}

/** Agent: their suspended packages, for the login pop-up and banner. */
export async function agentSuspensions(agentId) {
  const { data, error } = await supabaseAdmin.from('packages')
    .select('id, name, suspension_reason, suspended_at, suspension_seen_at, suspension_changes_at')
    .eq('created_by', agentId).eq('status', SUSPENDED)
    .order('suspended_at', { ascending: false });
  if (error) {
    if (isMissingColumn(error)) return [];
    throw error;
  }
  return (data || []).map((p) => ({
    id: p.id,
    name: p.name,
    reason: p.suspension_reason,
    suspendedAt: p.suspended_at,
    seen: !!p.suspension_seen_at,
    changesMadeAt: p.suspension_changes_at,
  }));
}

/** Agent: acknowledge the pop-up for these packages (theirs only). */
export async function markSeen({ agentId, packageIds }) {
  const ids = (Array.isArray(packageIds) ? packageIds : []).filter((id) => UUID_RE.test(String(id))).slice(0, 100);
  if (!ids.length) return 0;
  const { data, error } = await supabaseAdmin.from('packages')
    .update({ suspension_seen_at: new Date().toISOString() })
    .eq('created_by', agentId).eq('status', SUSPENDED).is('suspension_seen_at', null).in('id', ids)
    .select('id');
  if (error) throw error;
  return data?.length || 0;
}
