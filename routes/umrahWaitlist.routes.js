// routes/umrahWaitlist.routes.js — the Umrah waiting list
// Anyone, base /api/waitlist:
//   POST   /join              details + name and email: opens the account and signs in
//   POST   /code { phone }           sends a WhatsApp code; POST /code/check { phone, code } returns the proof to save with
//   POST   /link { email }    emails that link again
//   POST   /open { token }    the link in our email and WhatsApp: activates the account and signs in
// Pilgrim, base /api/waitlist (signed-in clients, email confirmed or not):
//   GET    /                  my entry, saved passports, and packages within and above my budget
//   PUT    /                  join or change my details
//   DELETE /                  leave: deletes the entry and saved passports
//   POST   /passports/:index/scan   multipart "passport": reads the photo, returns the details
//   PUT    /passports/:index        save the confirmed details
//   DELETE /passports/:index
//   POST   /password { password }   first password of an account opened by /join
// Superadmin, base /api/superadmin/waitlist (authenticateSuperadmin, mounted in server.js):
//   GET  /?filter=&page=&search=   POST /announce { since? }   POST /:id/notify
//   GET  /passports/:id/image      POST /passports/:id/ok      POST /passports/:id/ask-again { reason }
import express from 'express';
import rateLimit from 'express-rate-limit';
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { requireAuth, requireUserType } from '../middleware/auth.middleware.js';
import { uploadRateLimiter } from '../middleware/security.middleware.js';
import { parsePassportImage, validatePassportFile, getPassportSignedUrl } from '../middleware/uploads/PassportUpload.js';
import {
  WaitlistError, confirmPassport, entryOf, entryView, leaveWaitlist, must, openPackages,
  packagesFor, passportView, passportsOf, removePassport, saveEntry, scanPassport, travellersOf,
} from '../services/umrahWaitlist.service.js';
import { announceBatch, announceOne, notifyPassportReceived } from '../services/umrahWaitlistNotify.service.js';
import { accountView, createPassword, joinWithNewAccount, requestLink, startSession } from '../services/umrahWaitlistAccount.service.js';
import { openLink } from '../services/umrahWaitlistLink.service.js';
import { checkCode, codesReady, sendCode } from '../services/umrahWaitlistPhone.service.js';
import { templateSid } from '../services/whatsappNotify.js';
import { WAITLIST_FILTERS, askForNewPhoto, listWaitlist, loadPassport, markPassportOk } from '../services/umrahWaitlistAdmin.service.js';

const run = (what, fn, status = 200) => async (req, res) => {
  try {
    res.set('Cache-Control', 'no-store');
    return res.status(status).json({ success: true, ...(await fn(req, res)) });
  } catch (err) {
    if (err instanceof WaitlistError) return res.status(err.status).json({ success: false, code: err.code, message: err.message, error: err.message });
    logger.error(`[waitlist] could not ${what}`, { error: err.message });
    return res.status(500).json({ success: false, message: `Could not ${what}. Please try again.`, error: `Could not ${what}. Please try again.` });
  }
};

// ── Pilgrim ─────────────────────────────────────────────────────────────────
const router = express.Router();
const limiter = rateLimit({ windowMs: 60_000, max: 30, standardHeaders: true, legacyHeaders: false, message: { success: false, message: 'Too many requests. Please slow down.' } });
// Generous: a mosque or office sharing one connection may sign up many people.
const joinLimiter = rateLimit({ windowMs: 15 * 60_000, max: 40, standardHeaders: true, legacyHeaders: false, message: { success: false, message: 'Too many sign-ups from this connection. Please try again in 15 minutes.' } });

const codeLimiter = rateLimit({ windowMs: 15 * 60_000, max: 40, standardHeaders: true, legacyHeaders: false, message: { success: false, message: 'Too many codes from this connection. Please try again in 15 minutes.' } });
const checkLimiter = rateLimit({ windowMs: 15 * 60_000, max: 100, standardHeaders: true, legacyHeaders: false, message: { success: false, message: 'Too many tries from this connection. Please try again in 15 minutes.' } });

router.post('/code', codeLimiter, run('send the code', (req) => sendCode(req.body?.phone, req.ip)));
router.post('/code/check', checkLimiter, run('check the code', (req) => checkCode(req.body?.phone, req.body?.code)));
router.post('/join', joinLimiter, run('add you to the list', async (req, res) => {
  const user = await joinWithNewAccount(req.body, req.ip);
  return { user, ...startSession(res, user) };
}, 201));

router.post('/link', joinLimiter, run('send the link', async (req) => { await requestLink(req.body?.email); return {}; }));
router.post('/open', joinLimiter, run('open your waiting list', async (req, res) => {
  const user = await openLink(req.body?.token, req.ip);
  return { role: user.role, user, ...startSession(res, user) };
}));

router.use(requireAuth, requireUserType(['client']));

const index = (req) => {
  if (!/^\d{1,2}$/.test(String(req.params.index))) throw new WaitlistError('Unknown traveller.');
  return Number(req.params.index);
};

async function mine(req) {
  const entry = await entryOf(req.user.id);
  const account = { ...(await accountView(req.user.id, entry)), linkOnWhatsApp: !!entry?.phone_verified_at && !!templateSid('waitlist_activate'), codesReady: codesReady() };
  if (!entry) return { account, entry: null, passports: [], packages: [] };
  const passports = await passportsOf(req.user.id);
  // Shown before Umrah reopens too. Their details must load even if this fails.
  const packages = await openPackages().then((all) => packagesFor(all, entry, { phone: req.user.phone, passports }))
    .catch((err) => { logger.error('[waitlist] packages not loaded', { error: err.message }); return []; });
  return {
    account, entry: entryView(entry), packages,
    passports: passports.filter((p) => p.verification_status !== 'draft' && p.traveler_index < travellersOf(entry)).map((p) => passportView(p, entry.travel_when)),
  };
}

router.get('/', run('load your waiting list', mine));
router.put('/', limiter, run('save your details', async (req) => {
  const saved = await saveEntry(req.user.id, req.body);
  return { ...(await mine(req)), ...saved };
}));
router.delete('/', limiter, run('remove you from the list', async (req) => { await leaveWaitlist(req.user.id); return {}; }));

router.post('/passports/:index/scan', uploadRateLimiter, parsePassportImage, validatePassportFile,
  run('read the passport', async (req) => scanPassport(req.user.id, index(req), req.passportFile, req.ip)));
router.put('/passports/:index', limiter, run('save the passport', async (req) => {
  const { travellerName } = await confirmPassport(req.user.id, index(req), req.body);
  notifyPassportReceived(req.user.id, travellerName); // never blocks or fails the save
  return mine(req);
}));
router.delete('/passports/:index', limiter, run('remove the passport', async (req) => { await removePassport(req.user.id, index(req)); return mine(req); }));
router.post('/password', limiter, run('save your password', async (req) => { await createPassword(req.user.id, req.body?.password); return {}; }));

export default router;

// ── Superadmin ──────────────────────────────────────────────────────────────
export const waitlistAdminRouter = express.Router();
const ID_RE = /^[0-9A-Za-z-]{1,64}$/;
waitlistAdminRouter.param('id', (req, res, next, id) => (ID_RE.test(String(id)) ? next() : res.status(400).json({ success: false, message: 'Invalid id' })));

async function audit(req, action, resourceId, reason = '') {
  try {
    await supabaseAdmin.from('superadmin_audit_logs').insert({
      superadmin_id: req.superadmin?.id, action, resource_type: 'waitlist', resource_id: String(resourceId), reason: String(reason).slice(0, 300),
      status: 'success', error_message: '', ip_address: (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || 'unknown',
      user_agent: req.get?.('user-agent') || 'unknown',
    });
  } catch { /* audit must not block */ }
}

waitlistAdminRouter.get('/', run('load the waiting list', async (req) => listWaitlist({
  filter: WAITLIST_FILTERS.includes(req.query.filter) ? req.query.filter : 'all', page: req.query.page, search: req.query.search,
})));
waitlistAdminRouter.post('/announce', run('send the messages', async (req) => {
  const since = req.body?.since && !Number.isNaN(Date.parse(req.body.since)) ? new Date(req.body.since).toISOString() : null;
  const r = await announceBatch({ since });
  if (!since) await audit(req, 'WAITLIST_ANNOUNCED', 'all', 'Told the waiting list that Umrah has reopened');
  return r;
}));
waitlistAdminRouter.post('/:id/notify', run('send the message', async (req) => {
  const entry = must(await supabaseAdmin.from('umrah_waitlist').select('*').eq('id', req.params.id).maybeSingle());
  if (!entry) throw new WaitlistError('This person is no longer on the list.', 404);
  const result = await announceOne(entry);
  await audit(req, 'WAITLIST_NOTIFIED', entry.id);
  return { result };
}));
waitlistAdminRouter.get('/passports/:id/image', run('open the passport', async (req) => {
  const row = await loadPassport(req.params.id);
  const url = await getPassportSignedUrl(row.image_key, 300);
  if (!url) throw new WaitlistError('No passport photo is stored.', 404);
  await audit(req, 'PASSPORT_VIEWED', row.id, 'Viewed a waiting list passport');
  return { url, expiresIn: 300 };
}));
waitlistAdminRouter.post('/passports/:id/ok', run('approve the passport', async (req) => {
  await markPassportOk(req.params.id);
  await audit(req, 'PASSPORT_APPROVED', req.params.id, 'Waiting list passport checked');
  return {};
}));
waitlistAdminRouter.post('/passports/:id/ask-again', run('ask for a new photo', async (req) => {
  await askForNewPhoto(req.params.id, req.body?.reason);
  await audit(req, 'PASSPORT_REJECTED', req.params.id, req.body?.reason);
  return {};
}));
