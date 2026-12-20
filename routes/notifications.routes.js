// routes/notifications.routes.js — in-app notifications for any signed-in user
// Base: /api/notifications (requireAuth)
//   GET  /          latest 30 + unread count
//   POST /read      { ids?: [uuid] }  mark some (or all) as read
// Rows live in user_notifications (passport review, savings, payment plans…).
import express from 'express';
import { requireAuth } from '../middleware/auth.middleware.js';
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';

const router = express.Router();
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

router.use(requireAuth, (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });

router.get('/', async (req, res) => {
  try {
    const [list, unread] = await Promise.all([
      supabaseAdmin.from('user_notifications')
        .select('id, type, title, body, data, read_at, created_at')
        .eq('user_id', req.userId)
        .order('created_at', { ascending: false })
        .limit(30),
      supabaseAdmin.from('user_notifications')
        .select('id', { count: 'exact', head: true })
        .eq('user_id', req.userId)
        .is('read_at', null),
    ]);
    if (list.error) throw list.error;
    return res.json({ success: true, data: list.data || [], unread: unread.count || 0 });
  } catch (err) {
    logger.error('[notifications] list failed', { error: err.message, code: err.code });
    return res.status(500).json({ success: false, error: 'Could not load notifications.' });
  }
});

router.post('/read', async (req, res) => {
  try {
    const ids = Array.isArray(req.body?.ids) ? req.body.ids.filter((i) => UUID_RE.test(String(i))).slice(0, 100) : null;
    let q = supabaseAdmin.from('user_notifications').update({ read_at: new Date().toISOString() })
      .eq('user_id', req.userId).is('read_at', null);
    if (ids?.length) q = q.in('id', ids);
    const { error } = await q;
    if (error) throw error;
    return res.json({ success: true });
  } catch (err) {
    logger.error('[notifications] mark read failed', { error: err.message });
    return res.status(500).json({ success: false, error: 'Could not update notifications.' });
  }
});

export default router;
