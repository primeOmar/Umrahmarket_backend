// routes/passportReview.routes.js — superadmin passport review
// Base: /api/superadmin/passports (authenticateSuperadmin, mounted in server.js)
//   GET  /?status=awaiting|manual|failed|not_uploaded|approved|rejected|all
//        queue + bucket counts. not_uploaded lists bookings with no passport photo.
//   GET  /:id/image                                        5-minute link to the private scan
//   POST /:id/approve   { note? }                          releases it to the agent
//   POST /:id/reject    { reason }                         pilgrim must upload again
// Every action is written to superadmin_audit_logs.
import express from 'express';
import { supabaseAdmin } from '../config/supabase.js';
import { getPassportSignedUrl } from '../middleware/uploads/PassportUpload.js';
import {
  PassportReviewError, listForReview, loadRow, approvePassport, rejectPassport, hasImage, REVIEW_FILTERS,
} from '../services/passportReview.service.js';

const router = express.Router();
const ID_RE = /^[0-9A-Za-z-]{1,64}$/;

async function audit(req, action, resourceId, reason, status = 'success', errorMsg = '') {
  try {
    await supabaseAdmin.from('superadmin_audit_logs').insert({
      superadmin_id: req.superadmin?.id, action, resource_type: 'passport',
      resource_id: String(resourceId), reason: String(reason || '').slice(0, 300), status, error_message: errorMsg,
      ip_address: (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown',
      user_agent: req.get?.('user-agent') || 'unknown',
    });
  } catch { /* audit must not block */ }
}

function sendError(res, err, fallback) {
  if (err instanceof PassportReviewError) {
    return res.status(err.status).json({ success: false, code: err.code, message: err.message });
  }
  console.error('[passport-review]', fallback, err?.message);
  return res.status(500).json({ success: false, message: fallback });
}

const reviewer = (req) => req.superadmin?.email || req.superadmin?.username || req.superadmin?.id || 'superadmin';

router.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });

router.param('id', (req, res, next, id) => {
  if (!ID_RE.test(String(id))) return res.status(400).json({ success: false, message: 'Invalid passport id' });
  return next();
});

router.get('/', async (req, res) => {
  try {
    const status = REVIEW_FILTERS.includes(req.query.status) ? req.query.status : 'awaiting';
    const result = await listForReview(status);
    return res.json({ success: true, status, ...result });
  } catch (err) { return sendError(res, err, 'Could not load passports'); }
});

router.get('/:id/image', async (req, res) => {
  try {
    const row = await loadRow(req.params.id);
    if (!hasImage(row)) return res.status(404).json({ success: false, message: 'No passport image stored for this traveler.' });
    const url = row.image_key
      ? await getPassportSignedUrl(row.image_key, 300)
      : row.passport_image_url;
    if (!url) return res.status(503).json({ success: false, message: 'Image storage is not configured.' });
    await audit(req, 'PASSPORT_VIEWED', row.id, `Viewed passport image (traveler ${row.traveler_index ?? 0})`);
    return res.json({ success: true, url, expiresIn: 300 });
  } catch (err) { return sendError(res, err, 'Could not open the passport image'); }
});

router.post('/:id/approve', async (req, res) => {
  try {
    const out = await approvePassport(req.params.id, reviewer(req), req.body?.note);
    await audit(req, 'PASSPORT_APPROVED', req.params.id, `Approved passport for ${out.name}; released to agent`);
    return res.json({ success: true, message: `Approved. ${out.name}'s passport is now shared with the agent.` });
  } catch (err) {
    await audit(req, 'PASSPORT_APPROVED', req.params.id, 'Approve failed', 'failed', err?.message);
    return sendError(res, err, 'Could not approve the passport');
  }
});

router.post('/:id/reject', async (req, res) => {
  try {
    const out = await rejectPassport(req.params.id, reviewer(req), req.body?.reason);
    await audit(req, 'PASSPORT_REJECTED', req.params.id, `Rejected passport for ${out.name}: ${req.body?.reason}`);
    return res.json({ success: true, message: `Rejected. ${out.name}'s owner has been asked to upload again.` });
  } catch (err) {
    await audit(req, 'PASSPORT_REJECTED', req.params.id, 'Reject failed', 'failed', err?.message);
    return sendError(res, err, 'Could not reject the passport');
  }
});

export default router;
