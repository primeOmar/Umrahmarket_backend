// services/whatsappTemplateSetup.service.js
// Create catalogued WhatsApp templates in Twilio (Content API), submit them to
// WhatsApp for approval, and keep their approval status in whatsapp_templates.
// Used by Superadmin → WhatsApp → Message templates and by
// scripts/whatsapp/setupTemplates.mjs.
//
// Needs TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN. Image (card) templates also
// need WHATSAPP_MEDIA_BASE_URL (or CLOUDFLARE_R2_PUBLIC_URL) and
// WHATSAPP_SAMPLE_IMAGE, a real JPG/PNG under that host that WhatsApp's
// reviewers can open. Buttons link to WHATSAPP_SITE_URL (default www.umrahmarket.net).
import logger from '../config/logger.js';
import { TEMPLATES, TEMPLATE_BY_KEY, contentCreateBody, lintTemplate, usesMedia } from './whatsappTemplates.catalog.js';
import { getWhatsAppSetting, isApproved, refreshTemplateSids, saveTemplateRow, storedTemplate } from './whatsappTemplateSids.js';

const API = 'https://content.twilio.com/v1';

/** Statuses after which WhatsApp still has the template under review. */
const IN_REVIEW = new Set(['pending', 'received']);
/** Statuses where submitting (again) makes sense. */
const SUBMITTABLE = new Set(['not submitted', 'unsubmitted', '']);

export class SetupError extends Error {
  constructor(message, status = 400) { super(message); this.status = status; }
}

export function setupSettings() {
  const media = (process.env.WHATSAPP_MEDIA_BASE_URL || process.env.CLOUDFLARE_R2_PUBLIC_URL || '').replace(/\/+$/, '');
  // Uploaded from the dashboard (broadcast form → "Use as sample"), or set on Render.
  const sampleImage = String(process.env.WHATSAPP_SAMPLE_IMAGE || getWhatsAppSetting('sample_image') || '').replace(/^\/+/, '');
  return {
    twilioReady: !!(process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN),
    site: (process.env.WHATSAPP_SITE_URL || 'https://www.umrahmarket.net').replace(/\/+$/, ''),
    media,
    sampleImage,
    mediaReady: !!(media && sampleImage),
  };
}

async function api(method, path, body) {
  const { TWILIO_ACCOUNT_SID: sid, TWILIO_AUTH_TOKEN: token } = process.env;
  if (!sid || !token) throw new SetupError('TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN are not set on the server.', 503);
  const res = await fetch(path.startsWith('http') ? path : `${API}${path}`, {
    method,
    headers: { Authorization: 'Basic ' + Buffer.from(`${sid}:${token}`).toString('base64'), 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json; try { json = text ? JSON.parse(text) : {}; } catch { json = { raw: text }; }
  if (!res.ok) throw new SetupError(`Twilio: ${json.message || text.slice(0, 300) || `HTTP ${res.status}`}`, res.status >= 500 ? 502 : 400);
  return json;
}

/** Every Content template in the Twilio account, by friendly name. */
export async function listTwilioContents() {
  const byName = new Map();
  let url = '/Content?PageSize=200';
  while (url) {
    const page = await api('GET', url);
    for (const c of page.contents || []) byName.set(c.friendly_name, c);
    url = page.meta?.next_page_url || null;
  }
  return byName;
}

/** Delete a Content template in Twilio. Never throws (a leftover copy is harmless). */
export async function deleteTwilioContent(contentSid) {
  try { await api('DELETE', `/Content/${contentSid}`); return true; }
  catch (err) { logger.warn('[whatsappTemplates] content not deleted', { sid: contentSid, error: err.message }); return false; }
}

/** WhatsApp approval status of a Content SID: { status, reason }. */
export async function fetchApproval(contentSid) {
  const r = await api('GET', `/Content/${contentSid}/ApprovalRequests`);
  const wa = r.whatsapp || {};
  return { status: String(wa.status || 'not submitted').toLowerCase(), reason: wa.rejection_reason || null };
}

/** The Twilio create body for a template (image cards get the sample image). */
export function buildCreateBody(t, settings = setupSettings()) {
  const b = contentCreateBody(t, { site: settings.site, media: settings.media || 'https://MEDIA-BASE-URL-NOT-SET' });
  if (usesMedia(t) && t.vars[0] === 'image_path') b.variables['1'] = settings.sampleImage || 'whatsapp/sample.jpg';
  return b;
}

const friendlyName = (t, version) => (version > 1 ? `${t.key}_v${version}` : t.key);

const statusPatch = (approval, extra = {}) => {
  const now = new Date().toISOString();
  return {
    approval_status: approval.status,
    rejection_reason: approval.reason || null,
    checked_at: now,
    ...(approval.status === 'approved' ? { approved_at: now } : {}),
    ...extra,
  };
};

async function submit(t, row, by) {
  // Already submitted (e.g. an earlier attempt went through but the status
  // saved here lagged behind)? Just record the real status: no second request.
  const before = await fetchApproval(row.content_sid).catch(() => null);
  if (before && !SUBMITTABLE.has(before.status)) {
    return saveTemplateRow(t.key, statusPatch(before, { submitted_at: row.submitted_at || new Date().toISOString(), updated_by: by }));
  }
  const posted = await api('POST', `/Content/${row.content_sid}/ApprovalRequests/whatsapp`, {
    name: row.approval_name || friendlyName(t, row.version || 1),
    category: t.category,
  });
  // Twilio's read side can still say "unsubmitted" for a moment after a
  // successful submit, so trust the submit response, then "received".
  let approval = await fetchApproval(row.content_sid).catch(() => null);
  if (!approval || SUBMITTABLE.has(approval.status)) {
    const s = String(posted?.status || '').toLowerCase();
    approval = { status: s && !SUBMITTABLE.has(s) ? s : 'received', reason: posted?.rejection_reason || null };
  }
  return saveTemplateRow(t.key, statusPatch(approval, { submitted_at: new Date().toISOString(), updated_by: by }));
}

function templateOrThrow(key) {
  const t = TEMPLATE_BY_KEY.get(key);
  if (!t) throw new SetupError(`Unknown template "${key}"`, 404);
  const problems = lintTemplate(t);
  if (problems.length) throw new SetupError(`${key} breaks WhatsApp rules: ${problems.join('; ')}`);
  return t;
}

/**
 * Make one catalogued template ready: create it in Twilio (or reuse the one
 * already there under the same name), save its SID, and submit it to WhatsApp.
 *
 * @param {string} key
 * @param {{ submit?: boolean, by?: string|null, existing?: Map }} [opts]
 * @returns {Promise<{ key, action: 'created'|'linked'|'unchanged', row }>}
 */
export async function setUpTemplate(key, { submit: doSubmit = true, by = null, existing = null } = {}) {
  const t = templateOrThrow(key);
  const settings = setupSettings();
  let row = storedTemplate(key);
  let action = 'unchanged';

  if (!row) {
    const version = 1;
    const name = friendlyName(t, version);
    const found = (existing || await listTwilioContents()).get(name);
    let contentSid = found?.sid;
    if (contentSid) {
      action = 'linked';
    } else {
      if (usesMedia(t) && !settings.mediaReady) {
        throw new SetupError('Image templates need WHATSAPP_MEDIA_BASE_URL (or CLOUDFLARE_R2_PUBLIC_URL) and WHATSAPP_SAMPLE_IMAGE set on the server first.');
      }
      const created = await api('POST', '/Content', { ...buildCreateBody(t, settings), friendly_name: name });
      contentSid = created.sid;
      action = 'created';
    }
    const approval = await fetchApproval(contentSid).catch(() => ({ status: 'not submitted', reason: null }));
    row = await saveTemplateRow(key, statusPatch(approval, {
      content_sid: contentSid, approval_name: name, version, category: t.category, updated_by: by,
    }));
  }

  if (doSubmit && SUBMITTABLE.has(String(row.approval_status || '').toLowerCase())) {
    row = await submit(t, row, by);
  }
  logger.info('[whatsappTemplates] set up', { key, action, sid: row.content_sid, status: row.approval_status, by });
  return { key, action, row };
}

/** Submit a created template to WhatsApp for approval. */
export async function submitTemplate(key, { by = null } = {}) {
  const t = templateOrThrow(key);
  const row = storedTemplate(key);
  if (!row) throw new SetupError('Create the template in Twilio first.');
  const s = String(row.approval_status || '').toLowerCase();
  if (isApproved(row) || IN_REVIEW.has(s)) throw new SetupError(`Already ${s === 'approved' ? 'approved' : 'in review'}.`);
  if (s === 'rejected') throw new SetupError('WhatsApp rejected this version. Fix the wording in the catalog, then use "Re-create".');
  return { key, row: await submit(t, row, by) };
}

/** Ask Twilio for the latest WhatsApp status and save it. */
export async function checkTemplate(key, { by = null } = {}) {
  templateOrThrow(key);
  const row = storedTemplate(key);
  if (!row) throw new SetupError('This template has not been created from the dashboard.');
  const approval = await fetchApproval(row.content_sid);
  return { key, row: await saveTemplateRow(key, statusPatch(approval, by ? { updated_by: by } : {})) };
}

/**
 * Replace a template that WhatsApp rejected (or that was never approved) with
 * a fresh copy of the catalog's current wording, under a new name
 * (key_v2, key_v3…), because WhatsApp will not take a rejected name again.
 * An approved template is never replaced here.
 */
export async function recreateTemplate(key, { submit: doSubmit = true, by = null } = {}) {
  const t = templateOrThrow(key);
  const settings = setupSettings();
  const old = storedTemplate(key);
  if (!old) return setUpTemplate(key, { submit: doSubmit, by });
  if (isApproved(old)) throw new SetupError('This template is approved and in use. Add a new catalog entry instead of replacing it.');
  if (usesMedia(t) && !settings.mediaReady) {
    throw new SetupError('Image templates need WHATSAPP_MEDIA_BASE_URL (or CLOUDFLARE_R2_PUBLIC_URL) and WHATSAPP_SAMPLE_IMAGE set on the server first.');
  }
  const version = (old.version || 1) + 1;
  const name = friendlyName(t, version);
  const created = await api('POST', '/Content', { ...buildCreateBody(t, settings), friendly_name: name });
  let row = await saveTemplateRow(key, {
    content_sid: created.sid, approval_name: name, version, category: t.category,
    approval_status: 'not submitted', rejection_reason: null, submitted_at: null, approved_at: null,
    checked_at: new Date().toISOString(), updated_by: by,
  });
  // The old copy is no longer used; failing to delete it is harmless.
  api('DELETE', `/Content/${old.content_sid}`).catch((err) => logger.warn('[whatsappTemplates] old content not deleted', { key, sid: old.content_sid, error: err.message }));
  if (doSubmit) row = await submit(t, row, by);
  logger.info('[whatsappTemplates] re-created', { key, version, sid: row.content_sid, by });
  return { key, action: 'created', row };
}

/**
 * Set up every template that has no SID yet (env or database).
 * Image templates are skipped while the media settings are missing.
 */
export async function setUpMissing({ audience = null, submit: doSubmit = true, by = null } = {}) {
  const settings = setupSettings();
  if (!settings.twilioReady) throw new SetupError('TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN are not set on the server.', 503);
  await refreshTemplateSids();
  const existing = await listTwilioContents();
  const results = [];
  for (const t of TEMPLATES) {
    if (audience && t.audience !== audience) continue;
    const envSet = /^HX[0-9a-f]{32}$/i.test(String(process.env[t.envVar] || '').trim());
    const row = storedTemplate(t.key);
    if (envSet) { results.push({ key: t.key, result: 'skipped', reason: 'already set on Render' }); continue; }
    if (row && !SUBMITTABLE.has(String(row.approval_status || '').toLowerCase())) {
      results.push({ key: t.key, result: 'skipped', reason: `already ${row.approval_status}` });
      continue;
    }
    if (!row && usesMedia(t) && !settings.mediaReady && !existing.has(t.key)) {
      results.push({ key: t.key, result: 'skipped', reason: 'image settings missing' });
      continue;
    }
    try {
      const r = await setUpTemplate(t.key, { submit: doSubmit, by, existing });
      results.push({ key: t.key, result: r.action, status: r.row.approval_status });
    } catch (err) {
      results.push({ key: t.key, result: 'failed', reason: err.message });
    }
  }
  return results;
}

/** Re-check templates still in WhatsApp review. Never throws. */
export async function syncPendingApprovals({ olderThanMs = 10 * 60 * 1000 } = {}) {
  if (!setupSettings().twilioReady) return 0;
  const all = await refreshTemplateSids();
  const cutoff = Date.now() - olderThanMs;
  let changed = 0;
  for (const row of all.values()) {
    const s = String(row.approval_status || '').toLowerCase();
    // In review, or created but showing "not submitted" (a submit may have
    // gone through after the status was saved).
    if (!IN_REVIEW.has(s) && !SUBMITTABLE.has(s)) continue;
    if (row.checked_at && new Date(row.checked_at).getTime() > cutoff) continue;
    try {
      const approval = await fetchApproval(row.content_sid);
      await saveTemplateRow(row.template_key, statusPatch(approval));
      if (approval.status !== s) {
        changed++;
        logger.info('[whatsappTemplates] approval changed', { key: row.template_key, from: s, to: approval.status });
      }
    } catch (err) {
      logger.warn('[whatsappTemplates] approval check failed', { key: row.template_key, error: err.message });
    }
  }
  return changed;
}

let timer = null;
/** Load saved SIDs now, then every 5 minutes reload them and re-check templates in review. */
export function startWhatsAppTemplateSync() {
  if (timer) return;
  refreshTemplateSids().then(() => syncPendingApprovals()).catch(() => {});
  timer = setInterval(() => { syncPendingApprovals().catch(() => {}); }, 5 * 60 * 1000);
  timer.unref?.();
}
