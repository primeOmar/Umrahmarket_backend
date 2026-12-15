// routes/faqs.routes.js
//   Public:     GET /api/faqs                      active chat FAQs (cached)
//   Superadmin: /api/superadmin/faqs (authenticateSuperadmin, mounted in server.js)
//     GET    /                 all FAQs
//     POST   /                 { question, answer, strongKeywords, keywords, phrases, active, sortOrder? }
//     PUT    /:id              same body
//     PATCH  /:id/toggle       active on/off
//     DELETE /:id
import express from 'express';
import rateLimit from 'express-rate-limit';
import { supabaseAdmin } from '../config/supabase.js';
import {
  FaqError, listAllFaqs, createFaq, updateFaq, toggleFaq, deleteFaq, listPublicFaqs,
} from '../services/faqs.service.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function sendError(res, err, fallback) {
  if (err instanceof FaqError) {
    if (err.status >= 500) console.error('[faqs]', err.message);
    return res.status(err.status).json({ success: false, code: err.code, message: err.message });
  }
  console.error('[faqs]', fallback, err?.message);
  return res.status(500).json({ success: false, message: fallback });
}

// ── Public ──────────────────────────────────────────────────────────────────
const router = express.Router();
router.get('/', rateLimit({
  windowMs: 60_000, max: 60, standardHeaders: true, legacyHeaders: false,
  message: { success: false, message: 'Too many requests.' },
}), async (_req, res) => {
  try {
    res.setHeader('Cache-Control', 'public, max-age=60');
    return res.json({ success: true, data: await listPublicFaqs() });
  } catch (err) { return sendError(res, err, 'Could not load FAQs'); }
});
export default router;

// ── Superadmin ──────────────────────────────────────────────────────────────
async function audit(req, action, resourceId, reason, status = 'success', errorMsg = '') {
  try {
    await supabaseAdmin.from('superadmin_audit_logs').insert({
      superadmin_id: req.superadmin?.id, action, resource_type: 'chat_faq',
      resource_id: String(resourceId), reason: String(reason || '').slice(0, 300), status, error_message: errorMsg,
      ip_address: (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown',
      user_agent: req.get?.('user-agent') || 'unknown',
    });
  } catch { /* audit must not block */ }
}

const withId = (handler) => async (req, res) => {
  if (!UUID_RE.test(String(req.params.id || ''))) return res.status(400).json({ success: false, message: 'Invalid FAQ id' });
  return handler(req, res);
};

export const faqsAdminRouter = express.Router();
faqsAdminRouter.use((_req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });

faqsAdminRouter.get('/', async (_req, res) => {
  try { return res.json({ success: true, data: await listAllFaqs() }); } catch (err) { return sendError(res, err, 'Could not load FAQs'); }
});

faqsAdminRouter.post('/', async (req, res) => {
  try {
    const data = await createFaq(req.body, req.superadmin?.id);
    await audit(req, 'FAQ_CREATED', data.id, data.question);
    return res.status(201).json({ success: true, data, message: 'FAQ created' });
  } catch (err) { return sendError(res, err, 'Could not save the FAQ'); }
});

faqsAdminRouter.put('/:id', withId(async (req, res) => {
  try {
    const data = await updateFaq(req.params.id, req.body, req.superadmin?.id);
    await audit(req, 'FAQ_UPDATED', data.id, data.question);
    return res.json({ success: true, data, message: 'FAQ updated' });
  } catch (err) { return sendError(res, err, 'Could not save the FAQ'); }
}));

faqsAdminRouter.patch('/:id/toggle', withId(async (req, res) => {
  try {
    const data = await toggleFaq(req.params.id, req.superadmin?.id);
    await audit(req, data.active ? 'FAQ_ACTIVATED' : 'FAQ_DEACTIVATED', data.id, data.question);
    return res.json({ success: true, data, message: data.active ? 'FAQ activated' : 'FAQ deactivated' });
  } catch (err) { return sendError(res, err, 'Could not update the FAQ'); }
}));

faqsAdminRouter.delete('/:id', withId(async (req, res) => {
  try {
    await deleteFaq(req.params.id);
    await audit(req, 'FAQ_DELETED', req.params.id, '');
    return res.json({ success: true, message: 'FAQ deleted' });
  } catch (err) { return sendError(res, err, 'Could not delete the FAQ'); }
}));
