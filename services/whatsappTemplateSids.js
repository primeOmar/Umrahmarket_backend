// services/whatsappTemplateSids.js
// Which Twilio Content SID (HX…) to send for each catalogued WhatsApp template.
//
//   1. The template's env var on Render, when it holds a valid HX… SID.
//   2. Otherwise the SID saved in public.whatsapp_templates by the dashboard's
//      "Create in Twilio" button, but only once WhatsApp has approved it.
//   3. Otherwise none: the message is skipped, as before.
//
// Senders call resolveTemplateSid() synchronously, so rows are kept in memory,
// refreshed from the database every few minutes and after every save.
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { TEMPLATES, TEMPLATE_BY_KEY, registerCustomTemplates } from './whatsappTemplates.catalog.js';
import { toTemplateDef } from './whatsappCustomTemplates.js';

export const SID_RE = /^HX[0-9a-f]{32}$/i;
const TABLE = 'whatsapp_templates';
// Looked up each time: dashboard-built templates join the catalog at runtime.
const byEnv = (envVar) => TEMPLATES.find((t) => t.envVar === envVar) || null;

/** @type {Map<string, object>} template_key → row */
let rows = new Map();
let tableMissingLogged = false;

// Content SIDs WhatsApp refused as missing, paused or rejected. Skipped for a
// while, so an old SID left on Render gives way to the approved dashboard copy.
const UNUSABLE_MS = 6 * 60 * 60 * 1000;
const unusable = new Map(); // sid → until
export function markSidUnusable(sid) {
  if (SID_RE.test(String(sid || ''))) unusable.set(sid, Date.now() + UNUSABLE_MS);
}
const usable = (sid) => SID_RE.test(String(sid || '')) && !((unusable.get(sid) || 0) > Date.now());

const envSid = (envVar) => {
  const v = String(process.env[envVar] || '').trim();
  return usable(v) ? v : null;
};

export const isApproved = (row) => String(row?.approval_status || '').toLowerCase() === 'approved';

/** The stored row for a template key (from memory), or null. */
export const storedTemplate = (key) => rows.get(key) || null;

/**
 * SID for a catalogued template's env var name, e.g. 'WHATSAPP_TEMPLATE_BOOKING_CONFIRMED'.
 * Env var names not in the catalog only ever use the env var.
 */
export function resolveTemplateSid(envVar) {
  const fromEnv = envSid(envVar);
  if (fromEnv) return fromEnv;
  const t = byEnv(envVar);
  const row = t ? rows.get(t.key) : null;
  return row && isApproved(row) && usable(row.content_sid) ? row.content_sid : null;
}

/** Same as resolveTemplateSid, by template key, with where the SID came from. */
export function templateSidInfo(key) {
  const t = TEMPLATE_BY_KEY.get(key);
  if (!t) return { sid: null, source: null };
  const fromEnv = envSid(t.envVar);
  if (fromEnv) return { sid: fromEnv, source: 'env' };
  const row = rows.get(key);
  if (row && isApproved(row) && usable(row.content_sid)) return { sid: row.content_sid, source: 'database' };
  return { sid: null, source: null };
}

/** Reload every stored row. Never throws; keeps the old rows on failure. */
export async function refreshTemplateSids() {
  try {
    const { data, error } = await supabaseAdmin.from(TABLE).select('*');
    if (error) throw error;
    rows = new Map((data || []).map((r) => [r.template_key, r]));
    tableMissingLogged = false;
    await refreshWhatsAppSettings();
    await refreshCustomTemplates();
    return rows;
  } catch (err) {
    if (!tableMissingLogged) {
      tableMissingLogged = true;
      logger.warn('[whatsappTemplates] could not load saved template SIDs (run sql/2026-12-20_whatsapp_templates.sql?)', { error: err.message });
    }
    return rows;
  }
}

/** Insert or update a template's row and update memory. Throws on database errors. */
export async function saveTemplateRow(key, patch) {
  const now = new Date().toISOString();
  const { data: existing, error: readErr } = await supabaseAdmin.from(TABLE)
    .select('*').eq('template_key', key).maybeSingle();
  if (readErr) throw readErr;
  const q = existing
    ? supabaseAdmin.from(TABLE).update({ ...patch, updated_at: now }).eq('template_key', key).select('*').maybeSingle()
    : supabaseAdmin.from(TABLE).insert({ template_key: key, ...patch, created_by: patch.updated_by ?? null, updated_at: now }).select('*').maybeSingle();
  const { data, error } = await q;
  if (error) throw error;
  const row = data || { ...(existing || { template_key: key }), ...patch };
  rows.set(key, row);
  return row;
}

// ── Settings (public.whatsapp_settings), cached the same way ────────────────
/** @type {Map<string, string>} */
let settings = new Map();

/** A dashboard setting, e.g. 'sample_image'. */
export const getWhatsAppSetting = (key) => settings.get(key) ?? null;

export async function refreshWhatsAppSettings() {
  try {
    const { data, error } = await supabaseAdmin.from('whatsapp_settings').select('key, value');
    if (error) throw error;
    settings = new Map((data || []).map((r) => [r.key, r.value]));
  } catch { /* table not created yet: keep what we have */ }
  return settings;
}

export async function saveWhatsAppSetting(key, value, by = null) {
  const now = new Date().toISOString();
  const { data: existing, error: readErr } = await supabaseAdmin.from('whatsapp_settings').select('key').eq('key', key).maybeSingle();
  if (readErr) throw readErr;
  const { error } = existing
    ? await supabaseAdmin.from('whatsapp_settings').update({ value, updated_by: by, updated_at: now }).eq('key', key)
    : await supabaseAdmin.from('whatsapp_settings').insert({ key, value, updated_by: by, updated_at: now });
  if (error) throw error;
  settings.set(key, value);
}

/** For tests. */
export const _clearUnusableForTest = () => unusable.clear();
export const _setRowsForTest = (list) => { rows = new Map(list.map((r) => [r.template_key, r])); };
export const _setSettingsForTest = (obj) => { settings = new Map(Object.entries(obj)); };

// ── Templates built on the dashboard (whatsapp_custom_templates) ───────────
let customMissingLogged = false;
/** Load dashboard-built templates into the catalog. Never throws. */
export async function refreshCustomTemplates() {
  try {
    const { data, error } = await supabaseAdmin.from('whatsapp_custom_templates').select('key, definition, active');
    if (error) throw error;
    const defs = [];
    for (const r of data || []) {
      try { defs.push(toTemplateDef({ ...r.definition, key: r.key, active: r.active !== false })); }
      catch (err) { logger.warn('[whatsappTemplates] bad custom template skipped', { key: r.key, error: err.message }); }
    }
    registerCustomTemplates(defs);
    customMissingLogged = false;
  } catch (err) {
    if (!customMissingLogged) {
      customMissingLogged = true;
      logger.warn('[whatsappTemplates] could not load custom templates (run sql/2026-12-22_whatsapp_custom_templates.sql?)', { error: err.message });
    }
  }
}
