// routes/customRequestsAdmin.routes.js — superadmin view of custom package requests
// Base: /api/superadmin/custom-requests (authenticateSuperadmin, mounted in server.js)
//   GET  /?status=open|accepted|closed|all     requests + client details + agent replies
//   POST /:id/resend-alert                      email/WhatsApp the superadmins again
//   POST /:id/offers/:recipientId/notify-client WhatsApp + email the client about an offer again
//   POST /:id/agents/:recipientId/whatsapp      send the request to one agent on WhatsApp
// New requests are emailed to superadmins automatically (inquiries.controller → createRequest).
import express from 'express';
import { supabaseAdmin } from '../config/supabase.js';
import {
  CustomRequestAdminError, REQUEST_FILTERS, listCustomRequestsForAdmin, notifySuperadminsNewCustomRequest,
} from '../services/customRequestAdmin.service.js';
import { notifyClientOfOffer } from '../services/customOfferNotify.service.js';
import { sendCustomRequestToAgent, CUSTOM_REQUEST_TEMPLATES } from '../services/whatsappAutoNotify.service.js';

const RESEND_GAP_MS = 6 * 60 * 60 * 1000; // one manual WhatsApp per agent per request every 6 hours

const router = express.Router();
const ID_RE = /^[0-9A-Za-z-]{1,64}$/;

router.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });

async function audit(req, action, resourceId, status = 'success', errorMsg = '') {
  try {
    await supabaseAdmin.from('superadmin_audit_logs').insert({
      superadmin_id: req.superadmin?.id, action, resource_type: 'custom_request',
      resource_id: String(resourceId), reason: '', status, error_message: errorMsg,
      ip_address: (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown',
      user_agent: req.get?.('user-agent') || 'unknown',
    });
  } catch { /* audit must not block */ }
}

router.get('/', async (req, res) => {
  try {
    const status = REQUEST_FILTERS.includes(req.query.status) ? req.query.status : 'open';
    const result = await listCustomRequestsForAdmin({ status });
    return res.json({ success: true, status, ...result });
  } catch (err) {
    const code = err instanceof CustomRequestAdminError ? err.status : 500;
    return res.status(code).json({ success: false, message: err instanceof CustomRequestAdminError ? err.message : 'Could not load custom requests' });
  }
});

router.post('/:id/resend-alert', async (req, res) => {
  const { id } = req.params;
  if (!ID_RE.test(String(id))) return res.status(400).json({ success: false, message: 'Invalid request id' });
  const r = await notifySuperadminsNewCustomRequest(id);
  if (r.reason === 'not_found') return res.status(404).json({ success: false, message: 'Request not found' });
  await audit(req, 'custom_request_resend_alert', id, r.ok ? 'success' : 'failed', r.error || '');
  if (!r.ok) {
    return res.status(502).json({
      success: false,
      message: r.recipients === 0
        ? 'No superadmin email addresses are set up. Add them to SUPERADMIN_ALERT_EMAILS or to an active superadmin account.'
        : 'The alert email could not be sent. Check the email settings and the server logs.',
    });
  }
  return res.json({ success: true, message: `Alert sent to ${r.sent} email address${r.sent === 1 ? '' : 'es'}.` });
});

const NOT_SENT = {
  template: 'the WhatsApp template is not live', no_phone: 'the client has no phone number', opted_out: 'the client turned off WhatsApp messages',
  no_email: 'the client has no email address',
};
router.post('/:id/offers/:recipientId/notify-client', async (req, res) => {
  const { id, recipientId } = req.params;
  if (!ID_RE.test(String(id)) || !ID_RE.test(String(recipientId))) return res.status(400).json({ success: false, message: 'Invalid id' });
  try {
    const { data: rcp } = await supabaseAdmin.from('custom_request_recipients')
      .select('id, status').eq('id', recipientId).eq('request_id', id).maybeSingle();
    if (rcp?.status !== 'responded') return res.status(404).json({ success: false, message: 'Offer not found.' });
    const { found, whatsapp, email } = await notifyClientOfOffer(rcp.id);
    if (!found) return res.status(409).json({ success: false, message: 'This request was sent by a guest without an account.' });
    const why = (r) => NOT_SENT[r.reason] || r.error || 'see the server logs';
    const message = [
      whatsapp.ok ? 'WhatsApp sent.' : `WhatsApp not sent: ${why(whatsapp)}.`,
      email.ok ? 'Email sent.' : `Email not sent: ${why(email)}.`,
    ].join(' ');
    const ok = whatsapp.ok || email.ok;
    await audit(req, 'custom_request_notify_client', `${id}:${recipientId}`, ok ? 'success' : 'failed', ok ? '' : message);
    return res.status(ok ? 200 : 502).json({ success: ok, message, whatsapp: whatsapp.ok, email: email.ok });
  } catch {
    return res.status(500).json({ success: false, message: 'The client could not be notified.' });
  }
});

router.post('/:id/agents/:recipientId/whatsapp', async (req, res) => {
  const { id, recipientId } = req.params;
  if (!ID_RE.test(String(id)) || !ID_RE.test(String(recipientId))) return res.status(400).json({ success: false, message: 'Invalid id' });
  try {
    const { data: rcp } = await supabaseAdmin.from('custom_request_recipients')
      .select('id, agent_id, request_id').eq('id', recipientId).eq('request_id', id).maybeSingle();
    if (!rcp) return res.status(404).json({ success: false, message: 'This agent did not receive this request.' });

    const { data: recent } = await supabaseAdmin.from('whatsapp_messages')
      .select('created_at').in('template_name', CUSTOM_REQUEST_TEMPLATES).eq('recipient_profile_id', rcp.agent_id)
      .neq('status', 'failed').gte('created_at', new Date(Date.now() - RESEND_GAP_MS).toISOString())
      .order('created_at', { ascending: false }).limit(1);
    if (recent?.length) {
      return res.status(429).json({ success: false, message: 'This agent already got a request WhatsApp in the last 6 hours. Use Chat on WhatsApp to message them directly.' });
    }

    const r = await sendCustomRequestToAgent(rcp.agent_id, id);
    await audit(req, 'custom_request_whatsapp_agent', `${id}:${rcp.agent_id}`, r.ok ? 'success' : 'failed', r.error || r.reason || '');
    if (r.ok) return res.json({ success: true, message: 'WhatsApp sent to the agent with a link to reply or attach a package.' });
    const msg = {
      template: 'The custom request WhatsApp template is not live yet (WHATSAPP_TEMPLATE_AGENT_CUSTOM_REQUEST). Use Chat on WhatsApp instead.',
      no_phone: 'This agent has no phone number on their profile.',
      opted_out: 'This agent turned off WhatsApp messages. Email or call them instead.',
      not_found: 'Request not found.',
    }[r.reason] || 'WhatsApp could not be sent. Check the WhatsApp settings and the server logs.';
    return res.status(r.reason === 'not_found' ? 404 : r.reason === 'failed' ? 502 : 409).json({ success: false, code: r.reason, message: msg });
  } catch (err) {
    return res.status(500).json({ success: false, message: 'WhatsApp could not be sent.' });
  }
});

export default router;
