// services/whatsappAutoNotify.service.js
// Automatic WhatsApp messages for agent payouts, custom requests and missing
// paperwork. Everything here is skipped quietly while a template is not live
// (or the person opted out) and never throws: the action that triggered it
// (a disbursement, a request, a decision) must never fail because of WhatsApp.
//
//   agent_payout_sent           Superadmin → Accounting → Disburse
//   agent_custom_request        a pilgrim sends a custom package request (ref + link)
//   agent_new_request           older version of the same message (fallback)
//   agent_offer_accepted        the pilgrim accepts an agent's offer
//   agent_bank_details_request  daily: verified agency with no bank account
//   booking_passport_reminder   daily: paid booking still missing passports
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import { notifyProfile, templateSid } from './whatsappNotify.js';
import { withClientCountry } from './customRequestCountry.service.js';

const DAY = 24 * 60 * 60 * 1000;
const REMIND_EVERY = 3 * DAY;
const REMIND_MAX = 3;

const firstName = (p, fallback = 'there') => String(p?.first_name || p?.company_name || fallback).trim();
const fullName = (p) => [p?.first_name, p?.last_name].filter(Boolean).join(' ').trim();
const kes = (n) => `KES ${Math.round(Number(n) || 0).toLocaleString('en-KE')}`;

/** Past reminders per profile: Map<profileId, { count, last }>. */
async function reminderHistory(template, ids) {
  const history = new Map();
  if (!ids.length) return history;
  const { data } = await supabase.from('whatsapp_messages').select('recipient_profile_id, created_at')
    .eq('template_name', template).in('recipient_profile_id', ids).neq('status', 'failed');
  for (const m of data || []) {
    const h = history.get(m.recipient_profile_id) || { count: 0, last: 0 };
    h.count++; h.last = Math.max(h.last, Date.parse(m.created_at) || 0);
    history.set(m.recipient_profile_id, h);
  }
  return history;
}
const reminderDue = (h, now) => !h || (h.count < REMIND_MAX && now - h.last >= REMIND_EVERY);

// ── Payouts ─────────────────────────────────────────────────────────────────

/** A booking payment was disbursed to the agent. agentShare in KES. */
export async function notifyPayoutSent(paymentId, agentShare) {
  try {
    if (!paymentId || !templateSid('agent_payout_sent')) return;
    const { data: p } = await supabase.from('payments')
      .select('id, user_id, package:packages(name, created_by)').eq('id', paymentId).maybeSingle();
    const agentId = p?.package?.created_by;
    if (!agentId) return;
    const [{ data: agent }, { data: client }] = await Promise.all([
      supabase.from('profiles').select('first_name, company_name').eq('id', agentId).maybeSingle(),
      p.user_id ? supabase.from('profiles').select('first_name, last_name').eq('id', p.user_id).maybeSingle() : Promise.resolve({ data: null }),
    ]);
    await notifyProfile('agent_payout_sent', agentId, {
      name: firstName(agent),
      amount: kes(agentShare),
      package: p.package?.name || 'a booking',
      client: fullName(client) || 'a pilgrim',
    });
  } catch (err) {
    logger.warn('[whatsappAutoNotify] payout notice failed', { paymentId, error: err.message });
  }
}

// ── Custom requests ─────────────────────────────────────────────────────────

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

/** "4 adults, 2 children, March 2027, 14 nights, 5-star hotels, budget USD 2,000 per person" */
export function requestSummary(d = {}) {
  const parts = [];
  const people = [];
  if (d.adults) people.push(`${d.adults} adult${d.adults === 1 ? '' : 's'}`);
  if (d.children) people.push(`${d.children} child${d.children === 1 ? '' : 'ren'}`);
  if (d.infants) people.push(`${d.infants} infant${d.infants === 1 ? '' : 's'}`);
  if (people.length) parts.push(people.join(', '));
  if (d.client_country) parts.push(d.client_country);
  if (d.travel_month) {
    const [y, m] = d.travel_month.split('-').map(Number);
    parts.push(`${MONTHS[m - 1]} ${y}${d.flexible_dates ? ' (flexible)' : ''}`);
  }
  if (d.nights) parts.push(`${d.nights} nights`);
  const stars = Math.max(d.makkah_stars || 0, d.madinah_stars || 0);
  if (stars) parts.push(`${stars}-star hotels`);
  if (d.budget) parts.push(`budget ${d.budget_currency || 'USD'} ${Number(d.budget).toLocaleString('en-US')}${d.budget_per_person ? ' per person' : ''}`);
  return parts.join(', ') || 'see the details in your dashboard';
}

/** Agent dashboard link that opens this request (login first if needed). No leading slash: the template adds it. */
export const customRequestPath = (requestId) => `agent/dashboard?tab=custom&request=${encodeURIComponent(String(requestId || '').slice(0, 6).toUpperCase())}`;

// Newest template first: agent_custom_request carries the reference and a
// link to that request; agent_new_request is the older, shorter message.
export const CUSTOM_REQUEST_TEMPLATES = ['agent_custom_request', 'agent_new_request'];
const liveRequestTemplate = (requestId) => (requestId && templateSid('agent_custom_request') ? 'agent_custom_request'
  : templateSid('agent_new_request') ? 'agent_new_request' : null);

function requestValues(agent, details, requestId) {
  return {
    name: firstName(agent),
    reference: String(requestId || '').slice(0, 6).toUpperCase(),
    summary: requestSummary(details),
    request_path: customRequestPath(requestId),
  };
}

/** A custom request went out to these agents. Sent one by one in the background. */
export async function notifyNewCustomRequest(agentIds, details, requestId = null) {
  try {
    const key = liveRequestTemplate(requestId);
    if (!agentIds?.length || !key) return { sent: 0 };
    const { data: agents } = await supabase.from('profiles').select('id, first_name, company_name').in('id', agentIds);
    let sent = 0;
    for (const a of agents || []) {
      const r = await notifyProfile(key, a.id, requestValues(a, details, requestId));
      if (r?.ok) sent++;
    }
    if (sent) logger.info(`[whatsappAutoNotify] custom request sent to ${sent} agent(s)`, { template: key });
    return { sent };
  } catch (err) {
    logger.warn('[whatsappAutoNotify] new request notice failed', { error: err.message });
    return { sent: 0 };
  }
}

/**
 * Superadmin → Custom Requests → Send WhatsApp: the same message to one agent.
 * Returns { ok } or { ok:false, reason: 'template'|'no_phone'|'failed', error }.
 */
export async function sendCustomRequestToAgent(agentId, requestId) {
  try {
    const key = liveRequestTemplate(requestId);
    if (!key) return { ok: false, reason: 'template' };
    const [{ data: agent }, { data: reqRow }] = await Promise.all([
      supabase.from('profiles').select('id, first_name, company_name, phone, whatsapp_opt_in').eq('id', agentId).maybeSingle(),
      supabase.from('custom_package_requests').select('id, client_id, guest_whatsapp, details').eq('id', requestId).maybeSingle(),
    ]);
    if (!reqRow) return { ok: false, reason: 'not_found' };
    const { data: client } = reqRow.client_id ? await supabase.from('profiles').select('phone').eq('id', reqRow.client_id).maybeSingle() : { data: null };
    if (!agent?.phone) return { ok: false, reason: 'no_phone' };
    if (agent.whatsapp_opt_in === false) return { ok: false, reason: 'opted_out' };
    const r = await notifyProfile(key, agentId, requestValues(agent, withClientCountry(reqRow.details, client?.phone ?? reqRow.guest_whatsapp), requestId), { event: 'superadmin_custom_request' });
    return r?.ok ? { ok: true, template: key } : { ok: false, reason: 'failed', error: r?.error };
  } catch (err) {
    logger.warn('[whatsappAutoNotify] single custom request send failed', { agentId, requestId, error: err.message });
    return { ok: false, reason: 'failed', error: err.message };
  }
}

/** The pilgrim accepted this recipient's offer. */
export async function notifyOfferAccepted(recipientId) {
  try {
    if (!recipientId || !templateSid('agent_offer_accepted')) return;
    const { data: rcp } = await supabase.from('custom_request_recipients')
      .select('agent_id, request_id').eq('id', recipientId).maybeSingle();
    if (!rcp?.agent_id) return;
    const { data: agent } = await supabase.from('profiles').select('first_name, company_name').eq('id', rcp.agent_id).maybeSingle();
    await notifyProfile('agent_offer_accepted', rcp.agent_id, {
      name: firstName(agent),
      reference: String(rcp.request_id || '').slice(0, 6).toUpperCase(),
    });
  } catch (err) {
    logger.warn('[whatsappAutoNotify] offer accepted notice failed', { recipientId, error: err.message });
  }
}

// ── Daily reminders ─────────────────────────────────────────────────────────

/**
 * Verified agencies with no bank account (or a rejected one): ask them to add
 * it. First 1 day after verification, then every 3 days, at most 3 times.
 */
export async function runBankDetailsReminders(now = Date.now()) {
  const T = 'agent_bank_details_request';
  if (!templateSid(T)) return { sent: 0 };
  const { data: agents, error } = await supabase.from('profiles')
    .select('id, first_name, company_name, updated_at')
    .eq('role', 'agent').eq('approved', true).eq('verification_status', 'approved');
  if (error) { logger.error('[whatsappAutoNotify] bank reminder query failed', { error: error.message }); return { sent: 0 }; }
  if (!agents?.length) return { sent: 0 };

  const ids = agents.map((a) => a.id);
  const [{ data: banks }, history] = await Promise.all([
    supabase.from('agent_payout_details').select('agent_id, status').eq('method', 'bank').in('agent_id', ids),
    reminderHistory(T, ids),
  ]);
  const hasBank = new Set((banks || []).filter((b) => b.status !== 'rejected').map((b) => b.agent_id));

  let sent = 0;
  for (const a of agents) {
    if (hasBank.has(a.id)) continue;
    const h = history.get(a.id);
    // Give a just-verified agency a day to add it from the dashboard pop-up.
    if (!h && a.updated_at && now - Date.parse(a.updated_at) < DAY) continue;
    if (!reminderDue(h, now)) continue;
    const r = await notifyProfile(T, a.id, { name: firstName(a) });
    if (r?.ok) sent++;
  }
  if (sent) logger.info(`[whatsappAutoNotify] sent ${sent} bank-details reminder(s)`);
  return { sent };
}

const BOOKING_LOOKBACK = 180 * DAY;

/**
 * Paid bookings with fewer passports uploaded than travellers: remind the
 * pilgrim 2 days after booking, then every 3 days, at most 3 times.
 */
export async function runBookingPassportReminders(now = Date.now()) {
  const T = 'booking_passport_reminder';
  if (!templateSid(T)) return { sent: 0 };
  const { data: bookings, error } = await supabase.from('bookings')
    .select('id, user_id, package_id, traveler_count, created_at, package:packages(name)')
    .eq('status', 'confirmed')
    .gte('created_at', new Date(now - BOOKING_LOOKBACK).toISOString())
    .lte('created_at', new Date(now - 2 * DAY).toISOString());
  if (error) { logger.error('[whatsappAutoNotify] passport reminder query failed', { error: error.message }); return { sent: 0 }; }
  if (!bookings?.length) return { sent: 0 };

  const userIds = [...new Set(bookings.map((b) => b.user_id).filter(Boolean))];
  const [{ data: passports }, { data: people }, history] = await Promise.all([
    supabase.from('passport_verifications').select('user_id, package_id, booking_id, traveler_index').in('user_id', userIds),
    supabase.from('profiles').select('id, first_name').in('id', userIds),
    reminderHistory(T, userIds),
  ]);
  const nameOf = new Map((people || []).map((p) => [p.id, p.first_name]));

  let sent = 0;
  const done = new Set(); // one reminder per pilgrim per run
  for (const b of bookings) {
    if (!b.user_id || done.has(b.user_id)) continue;
    const need = Math.max(1, Number(b.traveler_count) || 1);
    const travellers = new Set((passports || [])
      .filter((p) => p.user_id === b.user_id && (p.booking_id ? p.booking_id === b.id : p.package_id === b.package_id))
      .map((p) => p.traveler_index ?? 0));
    const missing = need - travellers.size;
    if (missing <= 0) continue;
    if (!reminderDue(history.get(b.user_id), now)) continue;
    done.add(b.user_id);
    const r = await notifyProfile(T, b.user_id, {
      name: (nameOf.get(b.user_id) || 'there').trim(),
      package: b.package?.name || 'your Umrah package',
      missing: `${missing} passport${missing === 1 ? '' : 's'}`,
    });
    if (r?.ok) sent++;
  }
  if (sent) logger.info(`[whatsappAutoNotify] sent ${sent} passport reminder(s)`);
  return { sent };
}
