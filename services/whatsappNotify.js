// services/whatsappNotify.js
// Send a catalogued WhatsApp template by key, with named variables:
//
//   await notifyProfile('passport_approved', pilgrimId, { name, traveler, package });
//   await notifyAdmins('admin_action_required', { item, details });
//
// - Template not set up yet (no HX… SID on Render, none approved from the
//   dashboard)? Skipped quietly,
//   so code can ship before WhatsApp approves the template.
// - Recipient opted out (profiles.whatsapp_opt_in = false) or no phone? Skipped.
// - Never throws: WhatsApp must never break the action that triggered it.
// Every attempt is logged in whatsapp_messages by sendWhatsAppTemplate.
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { sendWhatsAppTemplate } from './whatsappService.js';
import { TEMPLATE_BY_KEY } from './whatsappTemplates.catalog.js';
import { templateSidInfo } from './whatsappTemplateSids.js';

/** HX… SID to send: the env var on Render, else an approved one set up from the dashboard. */
export const templateSid = (key) => templateSidInfo(key).sid;

// WhatsApp rejects newlines/tabs and 4+ spaces inside variables, and an
// empty variable fails the send, so every value is flattened and defaulted.
export const cleanVar = (v, max = 900) => {
  const s = String(v ?? '').replace(/[\r\n\t]+/g, ' ').replace(/ {2,}/g, ' ').trim().slice(0, max);
  return s || '-';
};

const categoryFor = (t) => {
  if (t.category === 'MARKETING') return 'marketing_broadcast';
  if (t.key === 'booking_confirmed') return 'booking_confirmation';
  return t.audience === 'agent' ? 'agent_notice' : 'other';
};

/** Strip the media base URL so an image URL can fill a card's image variable. */
export function toMediaPath(url) {
  const base = String(process.env.WHATSAPP_MEDIA_BASE_URL || process.env.CLOUDFLARE_R2_PUBLIC_URL || '').replace(/\/+$/, '');
  const u = String(url || '');
  if (!base || !u.startsWith(`${base}/`)) return null;
  return u.slice(base.length + 1);
}

/** Map named values to {"1": …, "2": …} in the template's order. */
export function buildVariables(key, values = {}) {
  const t = TEMPLATE_BY_KEY.get(key);
  if (!t) throw new Error(`Unknown WhatsApp template "${key}"`);
  return Object.fromEntries(t.vars.map((name, i) => [String(i + 1), cleanVar(values[name])]));
}

/** Send to a phone number. Returns { ok, skipped?, error? }. */
export async function sendTemplate(key, { to, values = {}, meta = {} }) {
  try {
    const t = TEMPLATE_BY_KEY.get(key);
    if (!t) return { ok: false, skipped: true, error: `Unknown template ${key}` };
    const sid = templateSid(key);
    if (!sid) return { ok: false, skipped: true, error: `${t.key} not set up (${t.envVar})` };
    if (!to) return { ok: false, skipped: true, error: 'No phone number' };
    return await sendWhatsAppTemplate({
      to, templateSid: sid, templateName: key,
      variables: buildVariables(key, values),
      category: categoryFor(t), meta,
    });
  } catch (err) {
    logger.error('[whatsappNotify] send failed', { key, error: err.message });
    return { ok: false, error: err.message };
  }
}

/** Send to a profile (pilgrim or agent) if they have a phone and haven't opted out. */
export async function notifyProfile(key, profileId, values = {}, meta = {}) {
  try {
    if (!profileId || !templateSid(key)) return { ok: false, skipped: true };
    const { data: p } = await supabaseAdmin.from('profiles')
      .select('id, phone, whatsapp_opt_in, role').eq('id', profileId).maybeSingle();
    if (!p?.phone || p.whatsapp_opt_in === false) return { ok: false, skipped: true, error: 'No phone or opted out' };
    return await sendTemplate(key, { to: p.phone, values, meta: { recipientType: p.role || 'client', recipientId: p.id, ...meta } });
  } catch (err) {
    logger.error('[whatsappNotify] notifyProfile failed', { key, error: err.message });
    return { ok: false, error: err.message };
  }
}

/** Send to every active superadmin with a phone number. */
export async function notifyAdmins(key, values = {}, meta = {}) {
  try {
    if (!templateSid(key)) return { ok: false, skipped: true };
    const { data, error } = await supabaseAdmin.from('superadmin_credentials').select('phone_number, status');
    if (error) throw error;
    const phones = [...new Set((data || []).filter((a) => a.status === 'active' && a.phone_number).map((a) => a.phone_number))];
    const results = await Promise.all(phones.map((to) => sendTemplate(key, { to, values, meta: { recipientType: 'admin', ...meta } })));
    return { ok: results.some((r) => r.ok), sent: results.filter((r) => r.ok).length };
  } catch (err) {
    logger.error('[whatsappNotify] notifyAdmins failed', { key, error: err.message });
    return { ok: false, error: err.message };
  }
}
