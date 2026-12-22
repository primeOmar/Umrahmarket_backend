// Phones that receive app notifications (see services/push.service.js).
import express from 'express';
import { verifyToken } from '../middleware/auth.middleware.js';
import { authRateLimiter } from '../middleware/security.middleware.js';
import logger from '../config/logger.js';
import { forgetDevice, registerDevice, validDevice } from '../services/push.service.js';

const router = express.Router();

// POST /api/devices { token, platform: 'android'|'ios' }   signed in
router.post('/', verifyToken, async (req, res) => {
  const device = validDevice(req.body);
  if (!device?.platform) return res.status(400).json({ success: false, error: 'A device token and platform are required' });
  if (!['client', 'agent'].includes(req.user.role)) {
    return res.status(403).json({ success: false, error: 'Notifications are for pilgrims and agents' });
  }
  try {
    await registerDevice(req.user.id, device.token, device.platform);
    return res.json({ success: true });
  } catch (err) {
    logger.error('Device registration failed', { error: err?.message });
    return res.status(500).json({ success: false, error: 'Could not turn on notifications' });
  }
});

// POST /api/devices/remove { token }   no sign-in needed: a session may already have ended,
// and the phone must still stop getting the previous person's notifications.
router.post('/remove', authRateLimiter, async (req, res) => {
  const device = validDevice(req.body);
  if (!device) return res.status(400).json({ success: false, error: 'A device token is required' });
  try {
    await forgetDevice(device.token);
    return res.json({ success: true });
  } catch (err) {
    logger.error('Device removal failed', { error: err?.message });
    return res.status(500).json({ success: false, error: 'Could not turn off notifications' });
  }
});

export default router;
