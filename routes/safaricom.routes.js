// routes/safaricom.routes.js
import express from 'express';
import rateLimit from 'express-rate-limit';
import { requireAuth } from '../middleware/auth.middleware.js';
import {
  quote, initiate, callback, status, payoutResult, payoutTimeout,
  adminConfig, adminListTariffs, adminAddTariff, adminUpsertPayoutAccount, adminListPayoutAccounts,
  adminListPayouts, adminApprovePayout, adminCancelPayout,
} from '../controllers/safaricom.controller.js';

const limiter = (max, message) => rateLimit({
  windowMs: 60_000, max, standardHeaders: true, legacyHeaders: false,
  message: { success: false, message },
});

// Mounted at /api/payments/safaricom
const router = express.Router();
router.post('/quote', requireAuth, limiter(20, 'Too many requests.'), quote);
router.post('/initiate', requireAuth, limiter(5, 'Too many payment requests. Please wait.'), initiate);
router.get('/status/:checkoutRequestId', requireAuth, limiter(30, 'Too many status checks.'), status);
router.post('/callback', callback);              // public: Safaricom STK result
router.post('/payout/result', payoutResult);     // public: B2B/B2C ResultURL
router.post('/payout/timeout', payoutTimeout);   // public: B2B/B2C QueueTimeOutURL
export default router;

// Mounted at /api/superadmin/payments/safaricom behind authenticateSuperadmin
export const safaricomAdminRouter = express.Router();
safaricomAdminRouter.get('/config', adminConfig);
safaricomAdminRouter.get('/tariffs', adminListTariffs);
safaricomAdminRouter.post('/tariffs', adminAddTariff);
safaricomAdminRouter.get('/payout-accounts', adminListPayoutAccounts);
safaricomAdminRouter.post('/payout-accounts', adminUpsertPayoutAccount);
safaricomAdminRouter.get('/payouts', adminListPayouts);
safaricomAdminRouter.post('/payouts/:id/approve', adminApprovePayout);
safaricomAdminRouter.post('/payouts/:id/cancel', adminCancelPayout);
