import { resolveTemplateSid, refreshTemplateSids, storedTemplate, templateSidInfo } from '../services/whatsappTemplateSids.js';
import {
  SetupError, setupSettings, setUpTemplate, setUpMissing, submitTemplate, checkTemplate, recreateTemplate, fetchApproval,
  updateWording, updateChangedWording, wordingChanged,
} from '../services/whatsappTemplateSetup.service.js';
import express from 'express';
import twilio from 'twilio';
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import multer from 'multer';
import { BroadcastError, runBroadcast, recordOptOut } from '../services/whatsappBroadcast.service.js';
import { MediaError, UPLOAD_MAX_BYTES, mediaBaseUrl, uploadWhatsAppImage } from '../services/whatsappMedia.service.js';
import { saveWhatsAppSetting } from '../services/whatsappTemplateSids.js';
import {
  CampaignError, listCampaigns, createCampaign, updateCampaign, setCampaignActive, deleteCampaign, runCampaignNow,
} from '../services/whatsappCampaigns.service.js';
import {
  handleStatusWebhook,
  toE164Kenya,
  getWhatsAppConfigStatus,
  verifyTwilioAccount,
} from '../services/whatsappService.js';
import { TEMPLATES, TEMPLATE_BY_KEY, usesMedia } from '../services/whatsappTemplates.catalog.js';
import {
  CustomTemplateError, builderOptions, previewDefinition, listCustomTemplates, createCustomTemplate,
  updateCustomTemplate, setCustomTemplateActive, deleteCustomTemplate,
} from '../services/whatsappCustomTemplates.service.js';
import {
  resolveReminderRecipients,
  sendAgentPackageReminders,
} from '../services/agentPackageReminder.service.js';

// Mounted at /api/superadmin/whatsapp behind authenticateSuperadmin.
const router = express.Router();
// Mounted at /api/whatsapp (Twilio status callback, signature-verified).
const publicRouter = express.Router();

const MAX_RECIPIENTS = 2000;
const optedIn = (q) => q.or('whatsapp_opt_in.is.null,whatsapp_opt_in.eq.true');

export { parseNumbers } from '../services/whatsappBroadcast.service.js';

// GET /whatsapp/config — whether sending is ready, and why not (shown in the compose UI)
router.get('/config', async (req, res) => {
  const status = getWhatsAppConfigStatus();
  if (req.query.verify === '1' && status.ready) {
    const twilioCheck = await verifyTwilioAccount();
    if (!twilioCheck.ok) {
      status.ready = false;
      status.problems.push(`Twilio rejected the credentials: ${twilioCheck.error}`);
    }
    status.twilio = twilioCheck;
  }
  // mediaBase: host image-card pictures are served from (to preview an image path).
  res.json({ success: true, ...status, mediaBase: mediaBaseUrl() || null });
});

// GET /whatsapp/broadcasts/:id/messages — per-recipient delivery status for one broadcast
router.get('/broadcasts/:id/messages', async (req, res) => {
  if (!/^[0-9a-f-]{36}$/i.test(req.params.id)) {
    return res.status(400).json({ success: false, message: 'Invalid broadcast id' });
  }
  try {
    const { data, error } = await supabase
      .from('whatsapp_messages')
      .select('to_number, status, error_code, error_message, twilio_sid, created_at')
      .eq('broadcast_id', req.params.id)
      .order('created_at', { ascending: true })
      .limit(MAX_RECIPIENTS);
    if (error) throw error;
    const summary = {};
    for (const m of data || []) summary[m.status] = (summary[m.status] || 0) + 1;
    res.json({ success: true, summary, messages: data || [] });
  } catch (err) {
    logger.error('[whatsapp] broadcast messages failed', { error: err.message });
    res.status(500).json({ success: false, message: 'Could not load delivery status' });
  }
});

// GET /whatsapp/templates — approved Twilio Content Templates for the compose dropdown
router.get('/templates', async (_req, res) => {
  try {
    const client = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);
    const contents = await client.content.v1.contents.list({ limit: 100 });
    const templates = contents.map((c) => {
      const t = c.types || {};
      const body = t['twilio/text']?.body || t['twilio/quick-reply']?.body || t['twilio/call-to-action']?.body || t['twilio/card']?.title || t['twilio/media']?.body || '';
      // Variables can also sit in a card's image URL or button URL, so scan everything.
      const vars = [...new Set([...JSON.stringify(t).matchAll(/\{\{\s*(\d+)\s*\}\}/g)].map((m) => m[1]))].sort((a, b) => a - b);
      const def = CATALOG_BY_NAME.get(c.friendlyName);
      return {
        sid: c.sid, name: c.friendlyName, body, variables: vars,
        type: Object.keys(t)[0] || null,
        // Names for each {{n}} when the template is one of ours (helps the compose form).
        variableNames: def ? Object.fromEntries(def.vars.map((v, i) => [String(i + 1), v])) : null,
        audience: def?.audience || null,
        category: def?.category || null,
        hasImage: def ? usesMedia(def) : !!t['twilio/card']?.media?.length || !!t['twilio/media'],
      };
    });
    res.json({ success: true, templates });
  } catch (err) {
    logger.error('[whatsapp] list templates failed', { error: err.message });
    res.status(500).json({ success: false, message: 'Could not load templates from Twilio' });
  }
});

const CATALOG_BY_NAME = TEMPLATE_BY_KEY; // includes templates from the builder
const SID_RE = /^HX[0-9a-f]{32}$/i;

// GET /whatsapp/catalog?check=1 — every template UmrahMarket uses: which
// Content SID is used (Render env var, or one set up from the dashboard), and
// (check=1) its live WhatsApp approval status. Dashboard rows are saved.
router.get('/catalog', async (req, res) => {
  await refreshTemplateSids();
  const settings = setupSettings();
  const rows = TEMPLATES.map((t) => {
    const envSid = String(process.env[t.envVar] || '').trim();
    const stored = storedTemplate(t.key);
    const { sid, source } = templateSidInfo(t.key);
    return {
      key: t.key, audience: t.audience, category: t.category, envVar: t.envVar,
      description: t.description, usedBy: t.usedBy, vars: t.vars, existing: !!t.existing,
      custom: !!t.custom, trigger: t.trigger || null, active: t.custom ? t.active !== false : true,
      hasImage: usesMedia(t),
      preview: (() => { const d = Object.values(t.types({ site: 'https://www.umrahmarket.net', media: '[image]' }))[0]; return { body: d.body || d.title, footer: d.subtitle || null, buttons: (d.actions || []).map((a) => a.title) }; })(),
      // sidSet: a SID is in use for sending right now.
      sidSet: !!sid, sid, source,
      envSid: SID_RE.test(envSid) ? envSid : null,
      dashboard: stored ? {
        sid: stored.content_sid, status: stored.approval_status, reason: stored.rejection_reason || null,
        version: stored.version || 1, submittedAt: stored.submitted_at || null, checkedAt: stored.checked_at || null,
      } : null,
      // Status of the copy being sent; a Render SID's status is only known after check=1.
      approval: stored && (source !== 'env' || sid === stored.content_sid)
        ? { status: stored.approval_status, reason: stored.rejection_reason || null } : null,
      // New wording waiting for WhatsApp while the live version keeps sending.
      next: stored?.next_content_sid ? {
        sid: stored.next_content_sid, status: stored.next_status, reason: stored.next_reason || null, version: stored.next_version,
      } : null,
      // The catalog's wording differs from what is being sent (null = unknown until check=1).
      wordingChanged: null,
      // Image templates can't be created until the media settings exist.
      canCreate: settings.twilioReady && (!usesMedia(t) || settings.mediaReady),
    };
  });
  for (const r of rows) r.wordingChanged = await wordingChanged(r.key, { ask: false }).catch(() => null);
  if (req.query.check === '1' && settings.twilioReady) {
    await Promise.all(rows.map(async (r) => {
      const checkSid = r.dashboard?.sid || r.sid;
      if (!checkSid) return;
      try {
        if (r.dashboard) {
          const { row } = await checkTemplate(r.key);
          r.dashboard = { ...r.dashboard, status: row.approval_status, reason: row.rejection_reason || null, checkedAt: row.checked_at };
          r.next = rowOut(row).next;
          if (r.next === null && r.dashboard.sid !== row.content_sid) Object.assign(r.dashboard, { sid: row.content_sid, version: row.version || 1 });
          // Approved just now: it starts being used straight away.
          Object.assign(r, (({ sid, source }) => ({ sid, source, sidSet: !!sid }))(templateSidInfo(r.key)));
        }
        r.approval = r.source === 'env' && r.envSid !== r.dashboard?.sid
          ? await fetchApproval(r.envSid)
          : r.dashboard ? { status: r.dashboard.status, reason: r.dashboard.reason } : await fetchApproval(checkSid);
      } catch (err) { r.approval = { status: 'error', reason: err.message }; }
      if (r.sidSet) r.wordingChanged = await wordingChanged(r.key).catch(() => null);
    }));
  }
  const counts = {
    total: rows.length,
    configured: rows.filter((r) => r.sidSet).length,
    inReview: rows.filter((r) => !r.sidSet && ['pending', 'received'].includes(String(r.dashboard?.status || '').toLowerCase())).length,
    missing: rows.filter((r) => !r.sidSet && !r.dashboard).length,
    wordingChanged: rows.filter((r) => r.wordingChanged && !(r.next && ['pending', 'received'].includes(String(r.next.status || '').toLowerCase()))).length,
    newWordingInReview: rows.filter((r) => r.next && ['pending', 'received'].includes(String(r.next.status || '').toLowerCase())).length,
  };
  res.json({
    success: true, counts, templates: rows,
    setup: { twilioReady: settings.twilioReady, mediaReady: settings.mediaReady, site: settings.site, media: settings.media || null, sampleImage: settings.sampleImage || null },
  });
});

const setupFail = (res, err, what) => {
  const status = err instanceof SetupError ? err.status : 500;
  if (status >= 500) logger.error(`[whatsapp] ${what} failed`, { error: err.message });
  res.status(status).json({ success: false, message: status === 500 ? `Could not ${what}` : err.message });
};
const byWho = (req) => req.superadmin?.id || req.superadmin?.email || null;
const rowOut = (row) => ({
  sid: row.content_sid, status: row.approval_status, reason: row.rejection_reason || null, version: row.version || 1,
  next: row.next_content_sid ? { sid: row.next_content_sid, status: row.next_status, reason: row.next_reason || null, version: row.next_version } : null,
});

// POST /whatsapp/catalog/setup-missing { audience?, submit? = true }
// Creates in Twilio and submits every template with no SID yet.
router.post('/catalog/setup-missing', async (req, res) => {
  try {
    const { audience = null, submit = true } = req.body || {};
    if (audience && !['client', 'agent', 'admin'].includes(audience)) return res.status(400).json({ success: false, message: 'Unknown audience' });
    const results = await setUpMissing({ audience, submit: submit !== false, by: byWho(req) });
    const count = (k) => results.filter((r) => r.result === k).length;
    res.json({ success: true, results, created: count('created'), linked: count('linked'), failed: count('failed'), skipped: count('skipped') });
  } catch (err) { setupFail(res, err, 'set up templates'); }
});

// POST /whatsapp/catalog/update-wording-all { audience? } — every live template whose
// wording changed in the catalog: submit the new wording; the old keeps sending until approved.
router.post('/catalog/update-wording-all', async (req, res) => {
  try {
    const audience = req.body?.audience || null;
    if (audience && !['client', 'agent', 'admin'].includes(audience)) return res.status(400).json({ success: false, message: 'Unknown audience' });
    const results = await updateChangedWording({ audience, by: byWho(req) });
    const count = (k) => results.filter((r) => r.result === k).length;
    res.json({ success: true, results, submitted: count('submitted'), failed: count('failed'), skipped: count('skipped') });
  } catch (err) { setupFail(res, err, 'update the wording'); }
});

// POST /whatsapp/catalog/:key/update-wording — submit the catalog's new wording for a live template.
router.post('/catalog/:key/update-wording', async (req, res) => {
  try {
    const r = await updateWording(req.params.key, { by: byWho(req) });
    res.json({ success: true, template: rowOut(r.row) });
  } catch (err) { setupFail(res, err, 'update the wording'); }
});

// POST /whatsapp/catalog/:key/create { submit? = true } — create in Twilio (or link the
// one already there by the same name), save its SID, submit to WhatsApp.
router.post('/catalog/:key/create', async (req, res) => {
  try {
    const r = await setUpTemplate(req.params.key, { submit: req.body?.submit !== false, by: byWho(req) });
    res.json({ success: true, action: r.action, template: rowOut(r.row) });
  } catch (err) { setupFail(res, err, 'create the template'); }
});

// POST /whatsapp/catalog/:key/submit — submit a created template for WhatsApp approval.
router.post('/catalog/:key/submit', async (req, res) => {
  try {
    const r = await submitTemplate(req.params.key, { by: byWho(req) });
    res.json({ success: true, template: rowOut(r.row) });
  } catch (err) { setupFail(res, err, 'submit the template'); }
});

// POST /whatsapp/catalog/:key/check — refresh its WhatsApp approval status.
router.post('/catalog/:key/check', async (req, res) => {
  try {
    const r = await checkTemplate(req.params.key, { by: byWho(req) });
    res.json({ success: true, template: rowOut(r.row) });
  } catch (err) { setupFail(res, err, 'check the template'); }
});

// POST /whatsapp/catalog/:key/recreate — replace a rejected / unapproved copy with
// the catalog's current wording under a new name, and submit it.
router.post('/catalog/:key/recreate', async (req, res) => {
  try {
    const r = await recreateTemplate(req.params.key, { submit: req.body?.submit !== false, by: byWho(req) });
    res.json({ success: true, action: r.action, template: rowOut(r.row) });
  } catch (err) { setupFail(res, err, 're-create the template'); }
});

// GET /whatsapp/audience — counts shown in the compose UI
router.get('/audience', async (_req, res) => {
  try {
    const count = async (role) => {
      const { count: c, error } = await optedIn(
        supabase.from('profiles').select('id', { count: 'exact', head: true }).eq('role', role).not('phone', 'is', null)
      );
      if (error) throw error;
      return c || 0;
    };
    const [agents, clients, withoutPackages] = await Promise.all([
      count('agent'),
      count('client'),
      resolveReminderRecipients({ onlyWithoutPackages: true, ignoreCooldown: true }),
    ]);
    res.json({
      success: true,
      agents,
      clients,
      agentsWithoutPackages: withoutPackages.length,
      reminderTemplateConfigured: !!resolveTemplateSid('TWILIO_TEMPLATE_AGENT_PACKAGE_REMINDER_SID'),
    });
  } catch (err) {
    logger.error('[whatsapp] audience failed', { error: err.message });
    res.status(500).json({ success: false, message: 'Could not load audience' });
  }
});

// GET /whatsapp/agents — agents selectable in the compose UI
router.get('/agents', async (_req, res) => {
  try {
    const { data, error } = await supabase
      .from('profiles')
      .select('id, first_name, last_name, phone, whatsapp_opt_in')
      .eq('role', 'agent')
      .order('first_name', { ascending: true })
      .limit(1000);
    if (error) throw error;
    res.json({
      success: true,
      agents: (data || []).map((a) => ({
        id: a.id,
        name: `${a.first_name || ''} ${a.last_name || ''}`.trim() || 'Unnamed agent',
        phone: a.phone,
        sendable: !!a.phone && a.whatsapp_opt_in !== false,
      })),
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Could not load agents' });
  }
});

// GET /whatsapp/broadcasts — history
router.get('/broadcasts', async (_req, res) => {
  try {
    const { data, error } = await supabase
      .from('whatsapp_broadcasts')
      .select('id, template_name, audience, recipient_count, sent_count, failed_count, created_at')
      .order('created_at', { ascending: false })
      .limit(50);
    if (error) throw error;
    res.json({ success: true, broadcasts: data || [] });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Could not load history' });
  }
});

// POST /whatsapp/broadcast
// { audience: 'selected_agents'|'all_agents'|'clients'|'numbers_only',
//   agentIds?: string[], extraNumbers?: string|string[], templateSid, templateName?, variables?: {"1": "..."} }
// "{name}" inside a variable value is replaced with each recipient's first name.
router.post('/broadcast', async (req, res) => {
  const { audience = 'numbers_only', agentIds = [], extraNumbers = [], templateSid, templateName, variables = {} } = req.body || {};
  try {
    const r = await runBroadcast({ audience, agentIds, extraNumbers, templateSid, templateName, variables, createdBy: req.superadmin?.id || null });
    res.json({ success: true, ...r });
  } catch (err) {
    if (err instanceof BroadcastError) return res.status(err.status).json({ success: false, message: err.message, ...err.extra });
    logger.error('[whatsapp] broadcast failed', { error: err.message });
    res.status(500).json({ success: false, message: 'Broadcast failed' });
  }
});

// ── Images for image-card templates ─────────────────────────────────────────
const imageUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: UPLOAD_MAX_BYTES, files: 1 } });

// POST /whatsapp/media (multipart: image; ?sample=1 also makes it the sample
// image WhatsApp's reviewers see when image templates are submitted)
// → { path, url }: put `path` in the template's image variable.
router.post('/media', (req, res, next) => imageUpload.single('image')(req, res, (err) => {
  if (err) return res.status(400).json({ success: false, message: err.code === 'LIMIT_FILE_SIZE' ? `Image too large (max ${UPLOAD_MAX_BYTES / 1024 / 1024} MB)` : err.message });
  next();
}), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ success: false, message: 'No image received' });
    const by = req.superadmin?.id || null;
    const img = await uploadWhatsAppImage(req.file.buffer, { by });
    if (req.query.sample === '1') await saveWhatsAppSetting('sample_image', img.path, by);
    res.json({ success: true, ...img, sample: req.query.sample === '1' });
  } catch (err) {
    if (err instanceof MediaError) return res.status(err.status).json({ success: false, message: err.message });
    logger.error('[whatsapp] image upload failed', { error: err.message });
    res.status(500).json({ success: false, message: 'Image upload failed' });
  }
});

// ── Repeating campaigns ─────────────────────────────────────────────────────
const campaignFail = (res, err, what) => {
  if (err instanceof CampaignError) return res.status(err.status).json({ success: false, message: err.message });
  logger.error(`[whatsapp] ${what} failed`, { error: err.message });
  res.status(500).json({ success: false, message: `Could not ${what}` });
};

// GET /whatsapp/campaigns
router.get('/campaigns', async (_req, res) => {
  try { res.json({ success: true, campaigns: await listCampaigns() }); }
  catch (err) { campaignFail(res, err, 'load campaigns'); }
});

// POST /whatsapp/campaigns { name, templateSid, templateName?, variables, audience, agentIds?,
//   extraNumbers?, intervalDays, sendHour, endsAt?, sendNow? }
router.post('/campaigns', async (req, res) => {
  try {
    const by = req.superadmin?.id || null;
    const campaign = await createCampaign(req.body || {}, { by });
    const firstRound = req.body?.sendNow ? await runCampaignNow(campaign.id, { by }) : null;
    res.json({ success: true, campaign, firstRound });
  } catch (err) { campaignFail(res, err, 'create the campaign'); }
});

// PATCH /whatsapp/campaigns/:id — change image/text/audience/schedule; the next send uses it.
router.patch('/campaigns/:id', async (req, res) => {
  try { res.json({ success: true, campaign: await updateCampaign(req.params.id, req.body || {}, { by: req.superadmin?.id || null }) }); }
  catch (err) { campaignFail(res, err, 'update the campaign'); }
});

// POST /whatsapp/campaigns/:id/(pause|resume|run)
router.post('/campaigns/:id/:action(pause|resume|run)', async (req, res) => {
  const by = req.superadmin?.id || null;
  try {
    if (req.params.action === 'run') return res.json({ success: true, result: await runCampaignNow(req.params.id, { by }) });
    res.json({ success: true, campaign: await setCampaignActive(req.params.id, req.params.action === 'resume', { by }) });
  } catch (err) { campaignFail(res, err, `${req.params.action} the campaign`); }
});

// DELETE /whatsapp/campaigns/:id
router.delete('/campaigns/:id', async (req, res) => {
  try { await deleteCampaign(req.params.id); res.json({ success: true }); }
  catch (err) { campaignFail(res, err, 'delete the campaign'); }
});

// ── Template builder ────────────────────────────────────────────────────────
const customFail = (res, err, what) => {
  if (err instanceof CustomTemplateError || err instanceof SetupError) {
    return res.status(err.status).json({ success: false, message: err.message, problems: err.problems || [] });
  }
  logger.error(`[whatsapp] ${what} failed`, { error: err.message });
  res.status(500).json({ success: false, message: `Could not ${what}` });
};

// GET /whatsapp/custom-templates → saved builder templates + layouts + automatic events
router.get('/custom-templates', async (req, res) => {
  try { res.json({ success: true, templates: await listCustomTemplates(), options: builderOptions() }); }
  catch (err) { customFail(res, err, 'load your templates'); }
});

// POST /whatsapp/custom-templates/preview { definition, key? } → { problems, preview }
router.post('/custom-templates/preview', (req, res) => {
  const { problems, preview, def } = previewDefinition(req.body?.definition || {}, { key: req.body?.key || null });
  res.json({ success: true, problems, preview, key: def.key });
});

// POST /whatsapp/custom-templates { definition, submit? } — save (and optionally create + submit)
router.post('/custom-templates', async (req, res) => {
  try {
    const out = await createCustomTemplate(req.body?.definition || {}, { by: byWho(req), submit: req.body?.submit === true });
    res.status(201).json({ success: true, ...out, setup: out.setup ? { action: out.setup.action, ...rowOut(out.setup.row) } : null });
  } catch (err) { customFail(res, err, 'save the template'); }
});

// PUT /whatsapp/custom-templates/:key { definition }
router.put('/custom-templates/:key', async (req, res) => {
  try { res.json({ success: true, ...(await updateCustomTemplate(req.params.key, req.body?.definition || {}, { by: byWho(req) })) }); }
  catch (err) { customFail(res, err, 'update the template'); }
});

// POST /whatsapp/custom-templates/:key/(pause|resume) — automatic sending off/on
router.post('/custom-templates/:key/:action(pause|resume)', async (req, res) => {
  try { res.json({ success: true, ...(await setCustomTemplateActive(req.params.key, req.params.action === 'resume', { by: byWho(req) })) }); }
  catch (err) { customFail(res, err, 'change the template'); }
});

// DELETE /whatsapp/custom-templates/:key
router.delete('/custom-templates/:key', async (req, res) => {
  try { res.json({ success: true, ...(await deleteCustomTemplate(req.params.key)) }); }
  catch (err) { customFail(res, err, 'delete the template'); }
});

// POST /whatsapp/agent-package-reminder { onlyWithoutPackages?: boolean, ignoreCooldown?: boolean }
router.post('/agent-package-reminder', async (req, res) => {
  try {
    const { onlyWithoutPackages = true, ignoreCooldown = false } = req.body || {};
    const result = await sendAgentPackageReminders({
      onlyWithoutPackages: !!onlyWithoutPackages,
      ignoreCooldown: !!ignoreCooldown,
      createdBy: req.superadmin?.id || null,
    });
    res.json({ success: true, ...result });
  } catch (err) {
    if (err.status === 400) return res.status(400).json({ success: false, message: err.message });
    logger.error('[whatsapp] agent reminder failed', { error: err.message });
    res.status(500).json({ success: false, message: 'Could not send reminders' });
  }
});

// POST /api/whatsapp/status — Twilio delivery callback (public; signature verified)
publicRouter.post('/status', express.urlencoded({ extended: false }), async (req, res) => {
  const callbackUrl = process.env.TWILIO_STATUS_CALLBACK_URL;
  if (callbackUrl && process.env.TWILIO_AUTH_TOKEN) {
    const valid = twilio.validateRequest(
      process.env.TWILIO_AUTH_TOKEN,
      req.get('X-Twilio-Signature') || '',
      callbackUrl,
      req.body || {}
    );
    if (!valid) return res.sendStatus(403);
  }
  try {
    await handleStatusWebhook(req.body);
  } catch (err) {
    logger.error('[whatsapp] status webhook failed', { error: err.message });
  }
  res.sendStatus(200);
});

// POST /api/whatsapp/inbound — messages people send TO our WhatsApp number.
// Set this as the sender's "A message comes in" webhook in Twilio, and the same
// URL in TWILIO_INBOUND_WEBHOOK_URL (used to verify Twilio's signature).
//   STOP / UNSUBSCRIBE / ACHA  → profiles.whatsapp_opt_in = false (no more WhatsApp)
//   START / SUBSCRIBE          → profiles.whatsapp_opt_in = true
// Anything else: a short auto-reply pointing to the website chat.
const STOP_RE = /^\s*(stop|stop offers|stop promotions|unsubscribe|opt ?out|acha|sitaki)\s*[.!]?\s*$/i;
const START_RE = /^\s*(start|subscribe|opt ?in|anza)\s*[.!]?\s*$/i;

export function phoneVariants(raw) {
  const e164 = toE164Kenya(String(raw || '').replace(/^whatsapp:/i, ''));
  if (!e164) return [];
  const digits = e164.slice(1);
  const out = new Set([e164, digits]);
  if (digits.startsWith('254')) { out.add(`0${digits.slice(3)}`); out.add(digits.slice(3)); }
  return [...out];
}

const twiml = (text) => `<?xml version="1.0" encoding="UTF-8"?><Response>${text ? `<Message>${String(text).replace(/[<>&]/g, '')}</Message>` : ''}</Response>`;

publicRouter.post('/inbound', express.urlencoded({ extended: false }), async (req, res) => {
  const url = process.env.TWILIO_INBOUND_WEBHOOK_URL;
  if (!url || !process.env.TWILIO_AUTH_TOKEN) return res.sendStatus(503);
  const valid = twilio.validateRequest(process.env.TWILIO_AUTH_TOKEN, req.get('X-Twilio-Signature') || '', url, req.body || {});
  if (!valid) return res.sendStatus(403);

  const text = String(req.body?.ButtonPayload || req.body?.ButtonText || req.body?.Body || '').trim();
  const variants = phoneVariants(req.body?.From);
  res.type('text/xml');
  try {
    if (variants.length && (STOP_RE.test(text) || START_RE.test(text))) {
      const optIn = START_RE.test(text);
      const { error } = await supabase.from('profiles').update({ whatsapp_opt_in: optIn }).in('phone', variants);
      if (error) throw error;
      // Also for numbers that aren't registered users (pasted into broadcasts / campaigns).
      await recordOptOut(variants[0], !optIn, text);
      logger.info('[whatsapp] opt-in changed by reply', { optIn, from: variants[0]?.replace(/\d{4}$/, '****') });
      return res.send(twiml(optIn
        ? 'You will receive UmrahMarket WhatsApp updates again. Reply STOP at any time to stop.'
        : 'Done. You will not receive UmrahMarket WhatsApp messages any more. Reply START to turn them back on.'));
    }
    return res.send(twiml('Thank you for your message. For help, chat with our team at https://www.umrahmarket.net or see answers at https://www.umrahmarket.net/faq'));
  } catch (err) {
    logger.error('[whatsapp] inbound handling failed', { error: err.message });
    return res.send(twiml(''));
  }
});

export default router;
export { publicRouter as publicWhatsappRoutes };
