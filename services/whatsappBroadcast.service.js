// services/whatsappBroadcast.service.js
// One broadcast: pick recipients, skip anyone who replied STOP, send the
// template to each (with {name} personalised), and record it in
// whatsapp_broadcasts. Used by POST /superadmin/whatsapp/broadcast and by
// repeating campaigns (whatsappCampaigns.service.js).
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import { sendWhatsAppBroadcast, toE164Kenya, getWhatsAppConfigStatus } from './whatsappService.js';

export const MAX_RECIPIENTS = 2000;
export const AUDIENCES = ['selected_agents', 'all_agents', 'clients', 'numbers_only'];
const optedIn = (q) => q.or('whatsapp_opt_in.is.null,whatsapp_opt_in.eq.true');

export class BroadcastError extends Error {
  constructor(message, status = 400, extra = {}) { super(message); this.status = status; this.extra = extra; }
}

/** Parse pasted numbers (comma / newline / semicolon separated) into unique E.164 numbers. */
export function parseNumbers(input) {
  const raw = Array.isArray(input) ? input : String(input || '').split(/[\n,;]+/);
  const valid = new Set();
  const invalid = [];
  for (const item of raw) {
    let n = String(item || '').trim().replace(/[\s\-().]/g, '');
    if (!n) continue;
    if (n.startsWith('00')) n = `+${n.slice(2)}`;
    const e164 = toE164Kenya(n);
    if (e164 && /^\+\d{8,15}$/.test(e164)) valid.add(e164);
    else invalid.push(String(item).trim());
  }
  return { valid: [...valid], invalid };
}

export const fillVariables = (variables, recipient) => {
  const out = {};
  for (const [k, v] of Object.entries(variables || {})) {
    out[k] = String(v ?? '')
      .replace(/\{name\}/gi, recipient.firstName || 'there')
      .replace(/[\r\n\t]+/g, ' ') // WhatsApp rejects newlines/tabs in variables
      .replace(/ {4,}/g, '   ')
      .trim();
  }
  return out;
};

/** E.164 numbers (from the given list) that replied STOP. Never throws. */
export async function optedOutNumbers(e164s) {
  const out = new Set();
  const list = [...new Set(e164s.filter(Boolean))];
  for (let i = 0; i < list.length; i += 500) {
    const { data, error } = await supabase.from('whatsapp_opt_outs').select('phone').in('phone', list.slice(i, i + 500));
    if (error) { logger.warn('[whatsapp] opt-out list unavailable', { error: error.message }); return out; }
    for (const r of data || []) out.add(r.phone);
  }
  return out;
}

/** Recipients for an audience, minus opted-out numbers. */
export async function resolveRecipients({ audience, agentIds = [], extraNumbers = [] }) {
  let profiles = [];
  if (audience === 'all_agents' || audience === 'clients') {
    const { data, error } = await optedIn(
      supabase.from('profiles').select('id, phone, first_name, last_name')
        .eq('role', audience === 'clients' ? 'client' : 'agent')
        .not('phone', 'is', null),
    );
    if (error) throw error;
    profiles = data || [];
  } else if (audience === 'selected_agents' && Array.isArray(agentIds) && agentIds.length) {
    const { data, error } = await optedIn(
      supabase.from('profiles').select('id, phone, first_name, last_name')
        .in('id', agentIds.slice(0, MAX_RECIPIENTS))
        .eq('role', 'agent')
        .not('phone', 'is', null),
    );
    if (error) throw error;
    profiles = data || [];
  }

  let recipients = profiles.map((p) => ({
    id: p.id, phone: p.phone, e164: toE164Kenya(p.phone),
    type: audience === 'clients' ? 'client' : 'agent',
    firstName: (p.first_name || '').trim(),
  }));
  const { valid, invalid } = parseNumbers(extraNumbers);
  const known = new Set(recipients.map((r) => r.e164));
  for (const phone of valid) {
    if (!known.has(phone)) { known.add(phone); recipients.push({ id: null, phone, e164: phone, type: 'external', firstName: '' }); }
  }

  const stopped = await optedOutNumbers(recipients.map((r) => r.e164));
  const before = recipients.length;
  recipients = recipients.filter((r) => !stopped.has(r.e164));
  return { recipients, invalid, profileCount: recipients.filter((r) => r.id).length, optedOut: before - recipients.length };
}

/**
 * Send one broadcast. Throws BroadcastError for bad input / config.
 * @returns {Promise<object>} the summary the dashboard shows
 */
export async function runBroadcast({
  audience = 'numbers_only', agentIds = [], extraNumbers = [], templateSid, templateName, variables = {},
  createdBy = null, campaignId = null,
}) {
  if (!/^HX[0-9a-f]{32}$/i.test(templateSid || '')) throw new BroadcastError('A valid Twilio template SID (HX…) is required');
  if (!AUDIENCES.includes(audience)) throw new BroadcastError('Invalid audience');

  // Refuse up-front if the sender/credentials are broken, instead of recording
  // one identical failure per recipient.
  const config = getWhatsAppConfigStatus();
  if (!config.ready) {
    logger.error('[whatsapp] broadcast blocked — WhatsApp not configured', { problems: config.problems });
    throw new BroadcastError(`WhatsApp is not configured: ${config.problems.join(' ')}`, 503);
  }

  const { recipients, invalid, profileCount, optedOut } = await resolveRecipients({ audience, agentIds, extraNumbers });
  if (recipients.length === 0) {
    throw new BroadcastError('No valid recipients with a WhatsApp number', 400, { invalidNumbers: invalid, optedOut });
  }
  if (recipients.length > MAX_RECIPIENTS) throw new BroadcastError(`Too many recipients (max ${MAX_RECIPIENTS} per broadcast)`);

  const row = {
    created_by: createdBy, template_sid: templateSid, template_name: templateName || templateSid,
    variables_map: variables, recipient_count: recipients.length, audience,
  };
  if (campaignId) row.campaign_id = campaignId;
  const { data: broadcast, error: bErr } = await supabase.from('whatsapp_broadcasts').insert(row).select().single();
  if (bErr) throw bErr;

  logger.info('[whatsapp] broadcast started', {
    broadcastId: broadcast.id, by: createdBy, campaignId, audience, recipients: recipients.length, optedOut, templateSid,
  });

  const { sentCount, failedCount, failed, abortedReason } = await sendWhatsAppBroadcast({
    recipients, templateSid, templateName: templateName || templateSid,
    category: 'marketing_broadcast', broadcastId: broadcast.id,
    buildVariables: (r) => fillVariables(variables, r),
  });

  await supabase.from('whatsapp_broadcasts').update({ sent_count: sentCount, failed_count: failedCount }).eq('id', broadcast.id);

  return {
    broadcastId: broadcast.id,
    recipientCount: recipients.length,
    profileRecipients: profileCount,
    externalRecipients: recipients.length - profileCount,
    optedOut,
    sentCount, failedCount, failed,
    abortedReason: abortedReason || null,
    invalidNumbers: invalid,
  };
}

/** Record a STOP / START reply for any number (registered or not). Never throws. */
export async function recordOptOut(e164, optOut, lastMessage = '') {
  if (!e164) return;
  try {
    if (optOut) {
      const { data } = await supabase.from('whatsapp_opt_outs').select('phone').eq('phone', e164).maybeSingle();
      if (data) await supabase.from('whatsapp_opt_outs').update({ opted_out_at: new Date().toISOString(), last_message: lastMessage.slice(0, 200) }).eq('phone', e164);
      else await supabase.from('whatsapp_opt_outs').insert({ phone: e164, last_message: lastMessage.slice(0, 200) });
    } else {
      await supabase.from('whatsapp_opt_outs').delete().eq('phone', e164);
    }
  } catch (err) {
    logger.warn('[whatsapp] opt-out not recorded', { error: err.message });
  }
}
