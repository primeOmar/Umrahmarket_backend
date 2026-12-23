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
import crypto from 'node:crypto';
import logger from '../config/logger.js';
import { TEMPLATES, TEMPLATE_BY_KEY, contentCreateBody, lintTemplate, usesMedia } from './whatsappTemplates.catalog.js';
import { getWhatsAppSetting, isApproved, refreshTemplateSids, saveTemplateRow, storedTemplate, templateSidInfo } from './whatsappTemplateSids.js';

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
    row = await saveRow(key, statusPatch(approval, {
      content_sid: contentSid, approval_name: name, version, category: t.category, updated_by: by,
      ...(action === 'created' ? await wordingColumn(catalogWording(t, settings)) : {}),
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
  let saved = await saveTemplateRow(key, statusPatch(approval, by ? { updated_by: by } : {}));
  if (saved.next_content_sid) saved = (await checkNextVersion(saved)) || saved;
  return { key, row: saved };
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
  if (isApproved(old)) throw new SetupError('This template is live. Use "Update wording": the new wording is reviewed while this one keeps sending.');
  if (usesMedia(t) && !settings.mediaReady) {
    throw new SetupError('Image templates need WHATSAPP_MEDIA_BASE_URL (or CLOUDFLARE_R2_PUBLIC_URL) and WHATSAPP_SAMPLE_IMAGE set on the server first.');
  }
  const version = (old.version || 1) + 1;
  const name = friendlyName(t, version);
  const created = await api('POST', '/Content', { ...buildCreateBody(t, settings), friendly_name: name });
  let row = await saveRow(key, {
    content_sid: created.sid, approval_name: name, version, category: t.category,
    approval_status: 'not submitted', rejection_reason: null, submitted_at: null, approved_at: null,
    checked_at: new Date().toISOString(), updated_by: by,
    ...(await wordingColumn(catalogWording(t, settings))),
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
    if (row.next_content_sid && lower(row.next_status) !== 'rejected') {
      const r = await checkNextVersion(row).catch((err) => { logger.warn('[whatsappTemplates] next version check failed', { key: row.template_key, error: err.message }); return null; });
      if (r && r.content_sid === row.next_content_sid) changed++;
    }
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

// ── Changing the wording of a live template ─────────────────────────────────
// WhatsApp approves exact wording. To change a live template, a new version
// (key_vN) is created and submitted as the "next" version; the approved one
// keeps sending until WhatsApp approves the new one, then the backend switches
// over (syncPendingApprovals, every 5 minutes) and deletes the old copy.

const lower = (v) => String(v || '').toLowerCase();
const MIGRATION_HINT = 'Run sql/2026-12-23_whatsapp_template_updates.sql in Supabase first.';

/** Short fingerprint of what a template says (text, footer, buttons, image slot). */
export function wordingOf(types) {
  const [type, d = {}] = Object.entries(types || {})[0] || [];
  const parts = [type, d.body || d.title || '', d.subtitle || '', (d.media || []).join(' '),
    (d.actions || []).map((a) => [a.type, a.title, a.url || a.phone || a.id || '']),
  ];
  return crypto.createHash('sha1').update(JSON.stringify(parts)).digest('hex').slice(0, 16);
}
export const catalogWording = (t, settings = setupSettings()) => wordingOf(buildCreateBody(t, settings).types);

// live_wording exists only after the migration: leave it out until then.
let wordingColumnOk = null;
async function wordingColumn(value) {
  if (wordingColumnOk === false) return {};
  return { live_wording: value };
}
async function saveRow(key, patch) {
  try {
    return await saveTemplateRow(key, patch);
  } catch (err) {
    if (/live_wording|next_/.test(err.message || '')) {
      wordingColumnOk = false;
      const { live_wording, ...rest } = patch;
      if (Object.keys(rest).some((k) => k.startsWith('next_'))) throw new SetupError(MIGRATION_HINT, 503);
      return saveTemplateRow(key, rest);
    }
    throw err;
  }
}

/** Fingerprint of the wording currently being sent for a template (null if not live). */
export async function liveWording(key) {
  const { sid } = templateSidInfo(key);
  if (!sid) return null;
  const row = storedTemplate(key);
  if (row && row.content_sid === sid && row.live_wording) return row.live_wording;
  const content = await api('GET', `/Content/${sid}`);
  const w = wordingOf(content.types);
  if (row && row.content_sid === sid && wordingColumnOk !== false) {
    await saveRow(key, { live_wording: w }).catch(() => {});
  }
  return w;
}

/** true / false, or null when it can't be known without asking Twilio (check=false). */
export async function wordingChanged(key, { ask = true } = {}) {
  const t = TEMPLATE_BY_KEY.get(key);
  if (!t) return null;
  const { sid } = templateSidInfo(key);
  if (!sid) return null;
  const row = storedTemplate(key);
  const known = row && row.content_sid === sid ? row.live_wording : null;
  const live = known || (ask ? await liveWording(key) : null);
  return live ? live !== catalogWording(t) : null;
}

/**
 * Submit the catalog's current wording for a template that is live. The live
 * version keeps sending until WhatsApp approves the new one.
 */
export async function updateWording(key, { by = null } = {}) {
  const t = templateOrThrow(key);
  const settings = setupSettings();
  const { sid } = templateSidInfo(key);
  if (!sid) throw new SetupError('This template is not live yet: use Create, Submit or Re-create instead.');
  const row = storedTemplate(key);
  if (row?.next_content_sid && IN_REVIEW.has(lower(row.next_status))) throw new SetupError('The new wording is already in WhatsApp review.');
  const wanted = catalogWording(t, settings);
  const live = await liveWording(key);
  if (live === wanted) throw new SetupError('The live template already has this wording.');
  if (usesMedia(t) && !settings.mediaReady) {
    throw new SetupError('Image templates need WHATSAPP_MEDIA_BASE_URL (or CLOUDFLARE_R2_PUBLIC_URL) and WHATSAPP_SAMPLE_IMAGE set on the server first.');
  }
  const version = Math.max(row?.version || 1, row?.next_version || 0) + 1;
  const name = friendlyName(t, version);
  if (row?.next_content_sid) void deleteTwilioContent(row.next_content_sid);

  const created = await api('POST', '/Content', { ...buildCreateBody(t, settings), friendly_name: name });
  let status = 'not submitted';
  let reason = null;
  try {
    const posted = await api('POST', `/Content/${created.sid}/ApprovalRequests/whatsapp`, { name, category: t.category });
    const s = lower(posted?.status);
    status = s && !SUBMITTABLE.has(s) ? s : 'received';
    reason = posted?.rejection_reason || null;
  } catch (err) {
    reason = err.message;
  }
  const now = new Date().toISOString();
  const patch = {
    next_content_sid: created.sid, next_approval_name: name, next_version: version,
    next_status: status, next_reason: reason, next_wording: wanted, next_submitted_at: now, updated_by: by,
    // Live only through a Render env var so far: record it here too.
    ...(!row ? { content_sid: sid, approval_name: t.key, version: 1, category: t.category, approval_status: 'approved', approved_at: now, checked_at: now, live_wording: live } : {}),
  };
  let saved;
  try { saved = await saveRow(key, patch); }
  catch (err) { await deleteTwilioContent(created.sid); throw err; }
  logger.info('[whatsappTemplates] new wording submitted', { key, version, sid: created.sid, status, by });
  return { key, row: saved };
}

/** Check the next version; switch over once WhatsApp approves it. Returns the saved row (or null). */
export async function checkNextVersion(row) {
  if (!row?.next_content_sid) return null;
  const key = row.template_key;
  const approval = await fetchApproval(row.next_content_sid);
  const now = new Date().toISOString();
  if (approval.status === 'approved') {
    const old = row.content_sid;
    const saved = await saveRow(key, {
      content_sid: row.next_content_sid, approval_name: row.next_approval_name, version: row.next_version,
      approval_status: 'approved', rejection_reason: null, approved_at: now, checked_at: now,
      submitted_at: row.next_submitted_at, live_wording: row.next_wording,
      next_content_sid: null, next_approval_name: null, next_version: null, next_status: null,
      next_reason: null, next_wording: null, next_submitted_at: null,
    });
    // A Render env var may still point at the old copy: keep it then.
    const envSid = String(process.env[TEMPLATE_BY_KEY.get(key)?.envVar] || '').trim();
    if (old && old !== envSid) void deleteTwilioContent(old);
    logger.info('[whatsappTemplates] switched to new wording', { key, version: row.next_version, sid: row.next_content_sid });
    return saved;
  }
  // Just submitted: Twilio may still say "unsubmitted" for a moment.
  const status = SUBMITTABLE.has(approval.status) && IN_REVIEW.has(lower(row.next_status)) ? row.next_status : approval.status;
  return saveRow(key, { next_status: status, next_reason: approval.reason || null });
}

/** Update the wording of every live template whose catalog wording changed. */
export async function updateChangedWording({ audience = null, by = null } = {}) {
  if (!setupSettings().twilioReady) throw new SetupError('TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN are not set on the server.', 503);
  await refreshTemplateSids();
  const results = [];
  for (const t of TEMPLATES) {
    if (audience && t.audience !== audience) continue;
    if (!templateSidInfo(t.key).sid) continue;
    const row = storedTemplate(t.key);
    if (row?.next_content_sid && IN_REVIEW.has(lower(row.next_status))) { results.push({ key: t.key, result: 'skipped', reason: 'new wording already in review' }); continue; }
    try {
      if (!(await wordingChanged(t.key))) continue;
      const r = await updateWording(t.key, { by });
      results.push({ key: t.key, result: 'submitted', status: r.row.next_status });
    } catch (err) {
      results.push({ key: t.key, result: 'failed', reason: err.message });
      if (err.status === 503) break; // migration missing: same for all
    }
  }
  return results;
}

let timer = null;
/** Load saved SIDs now, then every 5 minutes reload them and re-check templates in review. */
export function startWhatsAppTemplateSync() {
  if (timer) return;
  refreshTemplateSids().then(() => syncPendingApprovals()).catch(() => {});
  timer = setInterval(() => { syncPendingApprovals().catch(() => {}); }, 5 * 60 * 1000);
  timer.unref?.();
}
