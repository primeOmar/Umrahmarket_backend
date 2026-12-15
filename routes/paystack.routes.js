// routes/paystack.routes.js
import express from 'express';
import rateLimit from 'express-rate-limit';
import { requireAuth } from '../middleware/auth.middleware.js';
import {
  initialize, verify, webhook, adminListBanks, adminListSubaccounts, adminUpsertSubaccount, adminResyncSubaccount,
} from '../controllers/paystack.controller.js';

const limiter = (max, message) => rateLimit({
  windowMs: 60_000, max, standardHeaders: true, legacyHeaders: false,
  message: { success: false, message },
});

// Mounted at /api/payments/paystack
const router = express.Router();
router.post('/initialize', requireAuth, limiter(5, 'Too many payment requests. Please wait.'), initialize);
router.post('/verify', requireAuth, limiter(20, 'Too many verification attempts.'), verify);
router.post('/webhook', webhook);   // public: authenticated by x-paystack-signature
export default router;

// Mounted at /api/superadmin/payments/paystack behind authenticateSuperadmin
export const paystackAdminRouter = express.Router();
paystackAdminRouter.get('/banks', adminListBanks);
paystackAdminRouter.get('/subaccounts', adminListSubaccounts);
paystackAdminRouter.post('/subaccounts', adminUpsertSubaccount);
paystackAdminRouter.post('/subaccounts/resync', adminResyncSubaccount);
