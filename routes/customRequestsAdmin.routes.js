// routes/customRequestsAdmin.routes.js — superadmin view of custom package requests
// Base: /api/superadmin/custom-requests (authenticateSuperadmin, mounted in server.js)
//   GET  /?status=open|accepted|closed|all     requests + client details + agent replies
//   POST /:id/resend-alert                      email/WhatsApp the superadmins again
// New requests are emailed to superadmins automatically (inquiries.controller → createRequest).
import express from 'express';
import { supabaseAdmin } from '../config/supabase.js';
import {
  CustomRequestAdminError, REQUEST_FILTERS, listCustomRequestsForAdmin, notifySuperadminsNewCustomRequest,
} from '../services/customRequestAdmin.service.js';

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

export default router;
