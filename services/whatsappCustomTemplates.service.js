// services/whatsappCustomTemplates.service.js
// Save / edit / delete templates from the dashboard's Template builder.
// Once saved, a template is part of the catalog: "Create & submit", status
// checks, Broadcast and campaigns all work the same as for built-in ones.
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { TEMPLATE_BY_KEY } from './whatsappTemplates.catalog.js';
import { validateDefinition, toTemplateDef, triggerEvents, KINDS } from './whatsappCustomTemplates.js';
import { refreshCustomTemplates, refreshTemplateSids, storedTemplate, isApproved } from './whatsappTemplateSids.js';
import { SetupError, setUpTemplate, recreateTemplate, deleteTwilioContent } from './whatsappTemplateSetup.service.js';

const TABLE = 'whatsapp_custom_templates';

export class CustomTemplateError extends Error {
  constructor(message, status = 400, problems = []) { super(message); this.status = status; this.problems = problems; }
}

/** What the builder needs: layouts and the events a template can be attached to. */
export const builderOptions = () => ({ kinds: KINDS, events: triggerEvents() });

/** Rendered preview of a definition, with any problems. Saves nothing. */
export function previewDefinition(raw, { key = null } = {}) {
  const { def, problems } = validateDefinition(key ? { ...raw, key } : raw, { isNew: !key });
  let preview = null;
  try {
    const t = toTemplateDef(def);
    const d = Object.values(t.types({ site: 'https://www.umrahmarket.net', media: '[image]' }))[0];
    preview = { body: d.body || d.title, footer: d.subtitle || null, buttons: (d.actions || []).map((a) => ({ title: a.title, url: a.url })), vars: t.vars, image: t.vars[0] === 'image_path' };
  } catch { /* incomplete form */ }
  return { def, problems, preview };
}

const fingerprint = (def) => {
  const t = toTemplateDef(def);
  return JSON.stringify([t.category, t.vars, t.types({ site: 's', media: 'm' })]);
};

async function loadRow(key) {
  const { data, error } = await supabaseAdmin.from(TABLE).select('*').eq('key', key).maybeSingle();
  if (error) throw error;
  if (!data) throw new CustomTemplateError('Template not found.', 404);
  return data;
}

export async function listCustomTemplates() {
  const { data, error } = await supabaseAdmin.from(TABLE).select('*').order('created_at', { ascending: false });
  if (error) throw error;
  return (data || []).map((r) => ({ key: r.key, active: r.active !== false, definition: r.definition, createdAt: r.created_at, updatedAt: r.updated_at }));
}

/** Save a new template; with submit, also create it in Twilio and submit it to WhatsApp. */
export async function createCustomTemplate(raw, { by = null, submit = false } = {}) {
  const { def, problems } = validateDefinition(raw, { isNew: true });
  if (problems.length) throw new CustomTemplateError(problems[0], 400, problems);
  const { data: clash } = await supabaseAdmin.from(TABLE).select('key').eq('key', def.key).maybeSingle();
  if (clash) throw new CustomTemplateError(`Name: "${def.key}" is already used by another template.`, 409);
  const now = new Date().toISOString();
  const { key, ...definition } = def;
  const { error } = await supabaseAdmin.from(TABLE).insert({ key, definition, active: true, created_by: by, updated_by: by, created_at: now, updated_at: now });
  if (error) throw error;
  await refreshCustomTemplates();
  let setup = null;
  if (submit) setup = await setUpTemplate(key, { submit: true, by });
  logger.info('[whatsappCustomTemplates] created', { key, by, submitted: !!submit });
  return { key, setup };
}

/**
 * Edit. The wording of a template WhatsApp is reviewing or has approved can't
 * change (save it under a new name instead). A created-but-not-approved one is
 * re-created in Twilio with the new wording (submit it again after).
 */
export async function updateCustomTemplate(key, raw, { by = null } = {}) {
  const row = await loadRow(key);
  const { def, problems } = validateDefinition({ ...raw, key }, { isNew: false });
  if (problems.length) throw new CustomTemplateError(problems[0], 400, problems);
  const before = { ...row.definition, key };
  const wordingChanged = fingerprint(before) !== fingerprint(def);
  const stored = storedTemplate(key);
  const s = String(stored?.approval_status || '').toLowerCase();
  if (wordingChanged && stored && (isApproved(stored) || ['pending', 'received'].includes(s))) {
    throw new CustomTemplateError(`WhatsApp has ${isApproved(stored) ? 'approved' : 'is reviewing'} this wording, so it can't change. Use "Duplicate" to save the new wording under a new name.`, 409);
  }
  const { key: _k, ...definition } = def;
  const { error } = await supabaseAdmin.from(TABLE).update({ definition, updated_by: by, updated_at: new Date().toISOString() }).eq('key', key);
  if (error) throw error;
  await refreshCustomTemplates();
  let recreated = false;
  if (wordingChanged && stored) {
    await recreateTemplate(key, { submit: false, by });
    recreated = true;
  }
  return { key, recreated };
}

export async function setCustomTemplateActive(key, active, { by = null } = {}) {
  await loadRow(key);
  const { error } = await supabaseAdmin.from(TABLE).update({ active: !!active, updated_by: by, updated_at: new Date().toISOString() }).eq('key', key);
  if (error) throw error;
  await refreshCustomTemplates();
  return { key, active: !!active };
}

/** Delete the template, its Twilio copy (best effort) and its saved status. */
export async function deleteCustomTemplate(key) {
  await loadRow(key);
  const stored = storedTemplate(key);
  if (stored?.content_sid) await deleteTwilioContent(stored.content_sid);
  await supabaseAdmin.from('whatsapp_templates').delete().eq('template_key', key);
  const { error } = await supabaseAdmin.from(TABLE).delete().eq('key', key);
  if (error) throw error;
  await refreshTemplateSids();
  return { key, deleted: true };
}

export const isCustomKey = (key) => !!TEMPLATE_BY_KEY.get(key)?.custom;
export { SetupError };
