// services/whatsappCampaigns.service.js
// Repeating WhatsApp broadcasts ("campaigns"): set up once in Superadmin →
// WhatsApp, re-sent every interval_days at send_hour (Nairobi time) until
// paused, deleted or past ends_at. Editing a campaign (new image, new text,
// new audience) changes what the next send uses. Every send is a normal
// broadcast (whatsapp_broadcasts.campaign_id), so it shows in history, and
// people who replied STOP are skipped.
//
// The runner checks every 10 minutes. WHATSAPP_CAMPAIGNS_ENABLED=false turns it off.
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import { TEMPLATE_BY_KEY } from './whatsappTemplates.catalog.js';
import { resolveTemplateSid } from './whatsappTemplateSids.js';
import { AUDIENCES, BroadcastError, runBroadcast } from './whatsappBroadcast.service.js';

const TABLE = 'whatsapp_campaigns';
const NAIROBI_OFFSET_H = 3; // East Africa Time, no daylight saving
const DAY = 24 * 60 * 60 * 1000;

export class CampaignError extends Error {
  constructor(message, status = 400) { super(message); this.status = status; }
}

/** UTC time of `hour`:00 Nairobi on the Nairobi calendar day of `ms` plus `addDays`. */
function nairobiSlot(ms, addDays, hour) {
  const local = new Date(ms + NAIROBI_OFFSET_H * 3600 * 1000);
  return new Date(Date.UTC(local.getUTCFullYear(), local.getUTCMonth(), local.getUTCDate() + addDays, hour - NAIROBI_OFFSET_H));
}

/** The next send_hour slot that is at least 5 minutes away. */
export function firstRunAt(sendHour, now = Date.now()) {
  const today = nairobiSlot(now, 0, sendHour);
  return today.getTime() > now + 5 * 60 * 1000 ? today : nairobiSlot(now, 1, sendHour);
}

/** interval_days after `fromMs` (by Nairobi date), at send_hour. */
export function nextRunAfter(fromMs, intervalDays, sendHour) {
  return nairobiSlot(fromMs, intervalDays, sendHour);
}

/** HX… SID to send: the catalog template's live SID if it is one of ours, else the saved one. */
function sidFor(c) {
  const t = c.template_name ? TEMPLATE_BY_KEY.get(c.template_name) : null;
  return (t && resolveTemplateSid(t.envVar)) || c.template_sid;
}

const int = (v, min, max, dflt) => {
  if (v === undefined || v === null || v === '') return dflt;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new CampaignError(`Must be a whole number from ${min} to ${max}`);
  return n;
};

/** Validate and normalise create/update input. `partial` for updates. */
function clean(body = {}, { partial = false } = {}) {
  const out = {};
  const has = (k) => body[k] !== undefined;
  if (!partial || has('name')) {
    const name = String(body.name || '').trim().slice(0, 120);
    if (!name) throw new CampaignError('Give the campaign a name');
    out.name = name;
  }
  if (!partial || has('templateSid')) {
    if (!/^HX[0-9a-f]{32}$/i.test(body.templateSid || '')) throw new CampaignError('Choose an approved template');
    out.template_sid = body.templateSid;
    out.template_name = body.templateName ? String(body.templateName).slice(0, 120) : null;
  }
  if (!partial || has('variables')) {
    const vars = body.variables && typeof body.variables === 'object' ? body.variables : {};
    out.variables = Object.fromEntries(Object.entries(vars).map(([k, v]) => [String(k), String(v ?? '').slice(0, 1000)]));
    const t = (out.template_name ?? body.templateName) ? TEMPLATE_BY_KEY.get(out.template_name ?? body.templateName) : null;
    if (t) {
      const missing = t.vars.filter((_, i) => !String(out.variables[String(i + 1)] || '').trim());
      if (missing.length) throw new CampaignError(`Fill in: ${missing.join(', ').replace(/_/g, ' ')}`);
    }
  }
  if (!partial || has('audience')) {
    if (!AUDIENCES.includes(body.audience)) throw new CampaignError('Invalid audience');
    out.audience = body.audience;
  }
  if (!partial || has('agentIds')) out.agent_ids = Array.isArray(body.agentIds) ? body.agentIds.slice(0, 2000).map(String) : [];
  if (!partial || has('extraNumbers')) {
    out.extra_numbers = (Array.isArray(body.extraNumbers) ? body.extraNumbers.join('\n') : String(body.extraNumbers || '')).slice(0, 50000);
  }
  if (!partial || has('intervalDays')) {
    try { out.interval_days = int(body.intervalDays, 1, 90, 7); } catch (e) { throw new CampaignError(`Repeat every: ${e.message} days`); }
  }
  if (!partial || has('sendHour')) {
    try { out.send_hour = int(body.sendHour, 0, 23, 10); } catch (e) { throw new CampaignError(`Send time: ${e.message}`); }
  }
  if (!partial || has('endsAt')) {
    if (body.endsAt) {
      const d = new Date(body.endsAt);
      if (Number.isNaN(d.getTime())) throw new CampaignError('Invalid end date');
      out.ends_at = d.toISOString();
    } else out.ends_at = null;
  }
  return out;
}

export async function listCampaigns() {
  const { data, error } = await supabase.from(TABLE).select('*').order('created_at', { ascending: false }).limit(100);
  if (error) throw error;
  return data || [];
}

async function getCampaign(id) {
  const { data, error } = await supabase.from(TABLE).select('*').eq('id', id).maybeSingle();
  if (error) throw error;
  if (!data) throw new CampaignError('Campaign not found', 404);
  return data;
}

async function patch(id, fields) {
  const { data, error } = await supabase.from(TABLE).update({ ...fields, updated_at: new Date().toISOString() }).eq('id', id).select('*').maybeSingle();
  if (error) throw error;
  return data;
}

export async function createCampaign(body, { by = null } = {}) {
  const fields = clean(body);
  const now = new Date().toISOString();
  const row = {
    ...fields, active: true, run_count: 0,
    next_run_at: firstRunAt(fields.send_hour).toISOString(),
    created_by: by, updated_by: by, updated_at: now,
  };
  const { data, error } = await supabase.from(TABLE).insert(row).select('*').single();
  if (error) throw error;
  logger.info('[whatsappCampaigns] created', { id: data.id, name: data.name, every: data.interval_days, by });
  return data;
}

export async function updateCampaign(id, body, { by = null } = {}) {
  const old = await getCampaign(id);
  const fields = clean(body, { partial: true });
  const interval = fields.interval_days ?? old.interval_days;
  const hour = fields.send_hour ?? old.send_hour;
  if (old.active && (fields.interval_days !== undefined || fields.send_hour !== undefined)) {
    let next = old.last_run_at ? nextRunAfter(new Date(old.last_run_at).getTime(), interval, hour) : firstRunAt(hour);
    if (next.getTime() < Date.now()) next = firstRunAt(hour);
    fields.next_run_at = next.toISOString();
  }
  return patch(id, { ...fields, updated_by: by });
}

export async function setCampaignActive(id, active, { by = null } = {}) {
  const c = await getCampaign(id);
  const fields = { active, updated_by: by };
  if (active) {
    if (c.ends_at && new Date(c.ends_at).getTime() < Date.now()) throw new CampaignError('The end date has passed. Change it first.');
    const due = c.next_run_at && new Date(c.next_run_at).getTime() > Date.now() ? c.next_run_at : firstRunAt(c.send_hour).toISOString();
    fields.next_run_at = due;
  }
  return patch(id, fields);
}

export async function deleteCampaign(id) {
  await getCampaign(id);
  const { error } = await supabase.from(TABLE).delete().eq('id', id);
  if (error) throw error;
}

/** Send one round now and schedule the next. Records the result on the campaign. */
async function sendRound(c, { by = null } = {}) {
  let result;
  try {
    const r = await runBroadcast({
      audience: c.audience, agentIds: c.agent_ids || [], extraNumbers: c.extra_numbers || '',
      templateSid: sidFor(c), templateName: c.template_name || c.name, variables: c.variables || {},
      createdBy: by || c.created_by || null, campaignId: c.id,
    });
    result = { ok: r.sentCount > 0, at: new Date().toISOString(), broadcastId: r.broadcastId, sent: r.sentCount, failed: r.failedCount, optedOut: r.optedOut, recipients: r.recipientCount, error: r.abortedReason };
  } catch (err) {
    result = { ok: false, at: new Date().toISOString(), error: err.message };
    if (!(err instanceof BroadcastError)) logger.error('[whatsappCampaigns] send failed', { id: c.id, error: err.message });
  }
  await patch(c.id, { last_result: result, ...(result.broadcastId ? { last_broadcast_id: result.broadcastId } : {}) });
  logger.info('[whatsappCampaigns] round', { id: c.id, name: c.name, ...result });
  return result;
}

/** Schedule fields after a round sent at `nowMs`. */
function afterRound(c, nowMs) {
  const next = nextRunAfter(nowMs, c.interval_days, c.send_hour);
  const ended = c.ends_at && next.getTime() > new Date(c.ends_at).getTime();
  return { last_run_at: new Date(nowMs).toISOString(), run_count: (c.run_count || 0) + 1, next_run_at: ended ? null : next.toISOString(), active: ended ? false : c.active };
}

/** "Send now" from the dashboard: one round now; the schedule restarts from today. */
export async function runCampaignNow(id, { by = null } = {}) {
  const c = await getCampaign(id);
  await patch(id, afterRound(c, Date.now()));
  return sendRound(c, { by });
}

/**
 * Send every active campaign whose next_run_at has passed. Each one is
 * claimed first (next_run_at moved forward only if it still has the value we
 * read), so two server instances never send the same round twice.
 */
export async function runDueCampaigns(now = Date.now()) {
  const { data, error } = await supabase.from(TABLE).select('*').eq('active', true).lte('next_run_at', new Date(now).toISOString());
  if (error) { logger.warn('[whatsappCampaigns] could not load campaigns', { error: error.message }); return []; }
  const results = [];
  for (const c of data || []) {
    if (!c.next_run_at) continue;
    if (c.ends_at && new Date(c.ends_at).getTime() < now) { await patch(c.id, { active: false, next_run_at: null }); continue; }
    const { data: claimed, error: claimErr } = await supabase.from(TABLE)
      .update({ ...afterRound(c, now), updated_at: new Date(now).toISOString() })
      .eq('id', c.id).eq('next_run_at', c.next_run_at).select('id');
    if (claimErr || !claimed?.length) continue;
    results.push({ id: c.id, ...(await sendRound(c)) });
  }
  return results;
}

let timer = null;
export function startWhatsAppCampaignJob() {
  if (process.env.WHATSAPP_CAMPAIGNS_ENABLED === 'false') {
    logger.info('[whatsappCampaigns] disabled (WHATSAPP_CAMPAIGNS_ENABLED=false)');
    return;
  }
  if (timer) return;
  const tick = () => runDueCampaigns().catch((e) => logger.error('[whatsappCampaigns] run failed', { error: e.message }));
  setTimeout(tick, 60 * 1000).unref?.();
  timer = setInterval(tick, 10 * 60 * 1000);
  logger.info('[whatsappCampaigns] runner started (every 10 min)');
}
