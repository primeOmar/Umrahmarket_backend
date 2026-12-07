// routes/payments.providers.routes.js
// GET /api/payments/providers?currency=KES|USD
// Public: lists the payment methods checkout should offer, in priority order.
// Never 500s: if anything fails it returns today's defaults (PesaPal card),
// so checkout keeps working exactly as before.
import express from 'express';
import rateLimit from 'express-rate-limit';
import { checkoutOptions, DEFAULT_PROVIDERS } from '../services/payments/providers.registry.js';
import { adminListProviders, adminUpdateProvider } from '../controllers/paymentProviders.controller.js';

const router = express.Router();

const limiter = rateLimit({
  windowMs: 60_000, max: 60,
  standardHeaders: true, legacyHeaders: false,
  message: { success: false, message: 'Too many requests.' },
});

export const providersHandler = async (req, res) => {
  const currency = String(req.query.currency || 'KES').toUpperCase();
  if (!['KES', 'USD'].includes(currency)) {
    return res.status(400).json({ success: false, message: 'currency must be KES or USD' });
  }
  try {
    const result = await checkoutOptions({ currency });
    return res.json({ success: true, ...result });
  } catch {
    const fallback = DEFAULT_PROVIDERS
      .filter((p) => p.enabled && (currency === 'KES' || p.code === 'pesapal'))
      .map((p) => ({ code: p.code, displayName: p.display_name, method: p.code === 'pesapal' ? 'card' : 'mpesa', priority: p.checkout_priority }));
    return res.json({ success: true, currency, options: fallback, source: 'fallback' });
  }
};

router.get('/', limiter, providersHandler);

export default router;

// Mounted at /api/superadmin/payments/providers behind authenticateSuperadmin
export const providersAdminRouter = express.Router();
providersAdminRouter.get('/', adminListProviders);
providersAdminRouter.patch('/:code', adminUpdateProvider);
