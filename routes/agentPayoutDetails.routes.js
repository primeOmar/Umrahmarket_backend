// routes/agentPayoutDetails.routes.js
//
// Agent:      /api/agent-payout-details              (requireAuth + role agent)
//   GET  /            → own details, masked (last 4 digits only)
//   GET  /banks       → banks the system can settle to (?currency=KES|USD)
//   PUT  /bank        → { bankCode, accountName, accountNumber, currency }
//   PUT  /mpesa       → { channel: PAYBILL|TILL|PHONE, number, accountRef? }
//
// Superadmin: /api/superadmin/payout-details         (authenticateSuperadmin)
//   GET  /?status=pending|approved|rejected|all      → review queue (masked)
//   GET  /agent/:agentId                             → full details (audited)
//   POST /:id/approve  { expectedUpdatedAt }         → push to payout rail (pending or rejected)
//   POST /:id/revoke   { reason, expectedUpdatedAt } → disapprove approved details, stop payouts
//   POST /:id/reject   { reason, expectedUpdatedAt }
import express from 'express';
import rateLimit from 'express-rate-limit';
import { requireAuth } from '../middleware/auth.middleware.js';
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { notifyProfile, notifyAdmins } from '../services/whatsappNotify.js';
import {
  PayoutDetailsError, listPayoutBanks, validateBank, validateMpesa,
  getAgentPayoutDetails, saveAgentPayoutDetail,
  listSubmissions, getAgentPayoutDetailsForAdmin, approveSubmission, rejectSubmission, revokeApproval,
} from '../services/payments/agentPayoutDetails.service.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const limiter = (windowMs, max, message, keyByUser = true) => rateLimit({
  windowMs, max, standardHeaders: true, legacyHeaders: false,
  ...(keyByUser ? { keyGenerator: (req) => `${req.user?.id || req.superadmin?.id || req.ip}` } : {}),
  message: { success: false, message },
});

const clientIp = (req) => (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown';

function sendError(res, err, fallback) {
  if (err?.name === 'FieldCryptoUnavailableError') {
    console.error('[payout-details] PAYOUT_DETAILS_ENC_KEY is not configured');
    return res.status(503).json({ success: false, code: 'CRYPTO_UNAVAILABLE', message: 'Payout details are temporarily unavailable. Please try again later.' });
  }
  if (err instanceof PayoutDetailsError) {
    if (err.status >= 500) console.error('[payout-details]', err.message);
    return res.status(err.status).json({ success: false, code: err.code, message: err.message, ...(err.fields ? { fields: err.fields } : {}) });
  }
  console.error('[payout-details]', fallback, err?.message);
  return res.status(500).json({ success: false, message: fallback });
}

const noStore = (_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); };

/** Only agents may manage payout details; the role comes from the DB via requireAuth. */
export function requireAgent(req, res, next) {
  if (!req.user?.id) return res.status(401).json({ success: false, message: 'Authentication required' });
  if ((req.user.role || req.user.userType) !== 'agent') {
    logger.warn('Non-agent tried to access payout details', { userId: req.user.id, role: req.user.role, path: req.originalUrl });
    return res.status(403).json({ success: false, message: 'Only agencies can manage payout details' });
  }
  return next();
}

// ── Agent ───────────────────────────────────────────────────────────────────
const router = express.Router();
router.use(requireAuth, requireAgent, noStore);

router.get('/', limiter(60_000, 60, 'Too many requests.'), async (req, res) => {
  try {
    return res.json({ success: true, data: await getAgentPayoutDetails(req.user.id) });
  } catch (err) { return sendError(res, err, 'Could not load payout details'); }
});

router.get('/banks', limiter(60_000, 30, 'Too many requests.'), async (req, res) => {
  try {
    return res.json({ success: true, data: await listPayoutBanks(req.query.currency) });
  } catch (err) { return sendError(res, err, 'Could not load banks'); }
});

const writeLimiter = limiter(15 * 60_000, 10, 'Too many changes to payout details. Please wait 15 minutes.');

const saveHandler = (method) => async (req, res) => {
  try {
    const input = method === 'bank' ? await validateBank(req.body) : validateMpesa(req.body);
    const { detail, changed } = await saveAgentPayoutDetail(req.user.id, method, input);
    if (changed) {
      logger.warn('SECURITY: agent payout details submitted', {
        agentId: req.user.id, method, last4: (method === 'bank' ? input.accountNumber : input.number).slice(-4),
        ip: clientIp(req), userAgent: req.get('user-agent') || 'unknown',
      });
      notifyAdmins('admin_action_required', {
        item: method === 'bank' ? 'New bank details' : 'New M-Pesa payout details',
        details: `${req.user.company_name || [req.user.first_name, req.user.last_name].filter(Boolean).join(' ') || 'An agent'} submitted payout details for approval.`,
      });
    }
    return res.json({
      success: true, changed, data: detail,
      message: changed
        ? 'Saved. Our team will verify these details before any payout is sent to them.'
        : 'No changes: these details are already on file.',
    });
  } catch (err) { return sendError(res, err, 'Could not save payout details'); }
};

router.put('/bank', writeLimiter, saveHandler('bank'));
router.put('/mpesa', writeLimiter, saveHandler('mpesa'));

export default router;

// ── Superadmin ──────────────────────────────────────────────────────────────
async function audit(req, action, resourceId, reason, status = 'success', errorMsg = '') {
  try {
    await supabaseAdmin.from('superadmin_audit_logs').insert({
      superadmin_id: req.superadmin?.id, action, resource_type: 'agent_payout_details',
      resource_id: String(resourceId), reason, status, error_message: errorMsg,
      ip_address: clientIp(req), user_agent: req.get?.('user-agent') || 'unknown',
    });
  } catch { /* audit must not block */ }
}

export const payoutDetailsAdminRouter = express.Router();
payoutDetailsAdminRouter.use(noStore);

payoutDetailsAdminRouter.get('/', async (req, res) => {
  try {
    return res.json({ success: true, data: await listSubmissions(String(req.query.status || 'pending')) });
  } catch (err) { return sendError(res, err, 'Could not load payout submissions'); }
});

payoutDetailsAdminRouter.get('/agent/:agentId', limiter(60_000, 60, 'Too many requests.'), async (req, res) => {
  const { agentId } = req.params;
  if (!UUID_RE.test(agentId)) return res.status(400).json({ success: false, message: 'Invalid agent id' });
  try {
    const data = await getAgentPayoutDetailsForAdmin(agentId);
    if (data.bank || data.mpesa) await audit(req, 'PAYOUT_DETAILS_VIEWED', agentId, 'Viewed full payout details');
    return res.json({ success: true, data });
  } catch (err) { return sendError(res, err, 'Could not load payout details'); }
});

payoutDetailsAdminRouter.post('/:id/approve', limiter(60_000, 20, 'Too many approvals. Please wait a minute.'), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) return res.status(400).json({ success: false, message: 'Invalid id' });
  try {
    const data = await approveSubmission(id, req.superadmin?.id, req.body?.expectedUpdatedAt);
    await audit(req, 'PAYOUT_DETAILS_APPROVED', id, `${data.method} ${data.method === 'bank' ? data.accountNumber : data.number}`);
    notifyProfile('agent_payout_details_approved', data.agentId, { name: data.agentName || 'there', method: data.method === 'bank' ? 'Bank account' : 'M-Pesa' });
    return res.json({ success: true, data, message: 'Approved. Payouts will now go to these details.' });
  } catch (err) {
    await audit(req, 'PAYOUT_DETAILS_APPROVED', id, '', 'failed', err?.message || '');
    return sendError(res, err, 'Could not approve payout details');
  }
});

payoutDetailsAdminRouter.post('/:id/reject', limiter(60_000, 20, 'Too many requests.'), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) return res.status(400).json({ success: false, message: 'Invalid id' });
  try {
    const data = await rejectSubmission(id, req.superadmin?.id, req.body?.reason, req.body?.expectedUpdatedAt);
    await audit(req, 'PAYOUT_DETAILS_REJECTED', id, data.rejectionReason || '');
    notifyProfile('agent_payout_details_rejected', data.agentId, {
      name: data.agentName || 'there', method: data.method === 'bank' ? 'Bank account' : 'M-Pesa', reason: data.rejectionReason || 'Please check the details.',
    });
    return res.json({ success: true, data, message: 'Rejected. The agent will see your reason and can resubmit.' });
  } catch (err) { return sendError(res, err, 'Could not reject payout details'); }
});

payoutDetailsAdminRouter.post('/:id/revoke', limiter(60_000, 20, 'Too many requests.'), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) return res.status(400).json({ success: false, message: 'Invalid id' });
  try {
    const { detail, paystackNote } = await revokeApproval(id, req.superadmin?.id, req.body?.reason, req.body?.expectedUpdatedAt);
    await audit(req, 'PAYOUT_DETAILS_REVOKED', id, detail.rejectionReason || '', 'success', paystackNote || '');
    return res.json({
      success: true, data: detail,
      message: `Disapproved. Nothing more is paid to these details; the agent sees your reason.${paystackNote ? ` Note: ${paystackNote}` : ''}`,
    });
  } catch (err) {
    await audit(req, 'PAYOUT_DETAILS_REVOKED', id, '', 'failed', err?.message || '');
    return sendError(res, err, 'Could not disapprove payout details');
  }
});
