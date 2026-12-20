import { resolveTemplateSid, refreshTemplateSids, storedTemplate, templateSidInfo } from '../services/whatsappTemplateSids.js';
import {
  SetupError, setupSettings, setUpTemplate, setUpMissing, submitTemplate, checkTemplate, recreateTemplate, fetchApproval,
} from '../services/whatsappTemplateSetup.service.js';
import express from 'express';
import twilio from 'twilio';
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import {
  sendWhatsAppBroadcast,
  handleStatusWebhook,
  toE164Kenya,
  getWhatsAppConfigStatus,
  verifyTwilioAccount,
} from '../services/whatsappService.js';
import { TEMPLATES, usesMedia } from '../services/whatsappTemplates.catalog.js';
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

const fillVariables = (variables, recipient) => {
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
  res.json({ success: true, ...status });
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

const CATALOG_BY_NAME = new Map(TEMPLATES.map((t) => [t.key, t]));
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
      // Image templates can't be created until the media settings exist.
      canCreate: settings.twilioReady && (!usesMedia(t) || settings.mediaReady),
    };
  });
  if (req.query.check === '1' && settings.twilioReady) {
    await Promise.all(rows.map(async (r) => {
      const checkSid = r.dashboard?.sid || r.sid;
      if (!checkSid) return;
      try {
        if (r.dashboard) {
          const { row } = await checkTemplate(r.key);
          r.dashboard = { ...r.dashboard, status: row.approval_status, reason: row.rejection_reason || null, checkedAt: row.checked_at };
          // Approved just now: it starts being used straight away.
          Object.assign(r, (({ sid, source }) => ({ sid, source, sidSet: !!sid }))(templateSidInfo(r.key)));
        }
        r.approval = r.source === 'env' && r.envSid !== r.dashboard?.sid
          ? await fetchApproval(r.envSid)
          : r.dashboard ? { status: r.dashboard.status, reason: r.dashboard.reason } : await fetchApproval(checkSid);
      } catch (err) { r.approval = { status: 'error', reason: err.message }; }
    }));
  }
  const counts = {
    total: rows.length,
    configured: rows.filter((r) => r.sidSet).length,
    inReview: rows.filter((r) => !r.sidSet && ['pending', 'received'].includes(String(r.dashboard?.status || '').toLowerCase())).length,
    missing: rows.filter((r) => !r.sidSet && !r.dashboard).length,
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
const rowOut = (row) => ({ sid: row.content_sid, status: row.approval_status, reason: row.rejection_reason || null, version: row.version || 1 });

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

  if (!/^HX[0-9a-f]{32}$/i.test(templateSid || '')) {
    return res.status(400).json({ success: false, message: 'A valid Twilio template SID (HX…) is required' });
  }
  if (!['selected_agents', 'all_agents', 'clients', 'numbers_only'].includes(audience)) {
    return res.status(400).json({ success: false, message: 'Invalid audience' });
  }

  // Refuse up-front if the sender/credentials are broken, instead of recording
  // one identical failure per recipient.
  const config = getWhatsAppConfigStatus();
  if (!config.ready) {
    logger.error('[whatsapp] broadcast blocked — WhatsApp not configured', { problems: config.problems });
    return res.status(503).json({ success: false, message: `WhatsApp is not configured: ${config.problems.join(' ')}` });
  }

  try {
    let recipients = [];

    if (audience === 'all_agents' || audience === 'clients') {
      const { data, error } = await optedIn(
        supabase.from('profiles').select('id, phone, first_name, last_name')
          .eq('role', audience === 'clients' ? 'client' : 'agent')
          .not('phone', 'is', null)
      );
      if (error) throw error;
      recipients = data;
    } else if (audience === 'selected_agents' && Array.isArray(agentIds) && agentIds.length) {
      const { data, error } = await optedIn(
        supabase.from('profiles').select('id, phone, first_name, last_name')
          .in('id', agentIds.slice(0, MAX_RECIPIENTS))
          .eq('role', 'agent')
          .not('phone', 'is', null)
      );
      if (error) throw error;
      recipients = data;
    }

    recipients = recipients.map((p) => ({
      id: p.id,
      phone: p.phone,
      type: audience === 'clients' ? 'client' : 'agent',
      firstName: (p.first_name || '').trim(),
    }));
    const profileCount = recipients.length;

    const { valid, invalid } = parseNumbers(extraNumbers);
    const known = new Set(recipients.map((r) => toE164Kenya(r.phone)));
    for (const phone of valid) {
      if (!known.has(phone)) {
        known.add(phone);
        recipients.push({ id: null, phone, type: 'external', firstName: '' });
      }
    }

    if (recipients.length === 0) {
      return res.status(400).json({ success: false, message: 'No valid recipients with a WhatsApp number', invalidNumbers: invalid });
    }
    if (recipients.length > MAX_RECIPIENTS) {
      return res.status(400).json({ success: false, message: `Too many recipients (max ${MAX_RECIPIENTS} per broadcast)` });
    }

    const { data: broadcast, error: bErr } = await supabase
      .from('whatsapp_broadcasts')
      .insert({
        created_by: req.superadmin?.id || null,
        template_sid: templateSid,
        template_name: templateName || templateSid,
        variables_map: variables,
        recipient_count: recipients.length,
        audience,
      })
      .select()
      .single();
    if (bErr) throw bErr;

    logger.info('[whatsapp] broadcast started', {
      broadcastId: broadcast.id, by: req.superadmin?.id || null, audience, recipients: recipients.length, templateSid,
    });

    const { sentCount, failedCount, failed, abortedReason } = await sendWhatsAppBroadcast({
      recipients,
      templateSid,
      templateName: templateName || templateSid,
      category: 'marketing_broadcast',
      broadcastId: broadcast.id,
      buildVariables: (r) => fillVariables(variables, r),
    });

    await supabase.from('whatsapp_broadcasts').update({ sent_count: sentCount, failed_count: failedCount }).eq('id', broadcast.id);

    res.json({
      success: true,
      broadcastId: broadcast.id,
      recipientCount: recipients.length,
      profileRecipients: profileCount,
      externalRecipients: recipients.length - profileCount,
      sentCount,
      failedCount,
      failed,
      abortedReason: abortedReason || null,
      invalidNumbers: invalid,
    });
  } catch (err) {
    logger.error('[whatsapp] broadcast failed', { error: err.message });
    res.status(500).json({ success: false, message: 'Broadcast failed' });
  }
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
