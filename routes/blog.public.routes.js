import express from 'express';
import rateLimit from 'express-rate-limit';
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import { shareImageFor } from '../services/blogShareImage.service.js';

const router = express.Router();

// Same pace as the website (src/blog/blogFormat.js): 220 words a minute.
const readingMinutes = (content) => Math.max(1, Math.round(String(content || '').split(/\s+/).filter(Boolean).length / 220));
const toCard = ({ content, ...post }) => ({ ...post, reading_minutes: readingMinutes(content) });

// ─────────────────────────────────────────────────────────────────────────────
// GET /blog — published posts only, for the public /blog index.
// Query: ?category=News&limit=20&offset=0
// ─────────────────────────────────────────────────────────────────────────────
router.get('/', async (req, res) => {
  try {
    const { category } = req.query;
    const limit = Math.min(50, Math.max(1, Number.parseInt(req.query.limit, 10) || 20));
    const offset = Math.max(0, Number.parseInt(req.query.offset, 10) || 0);

    let query = supabase
      .from('blog_posts')
      .select(`
        id, slug, title, excerpt, cover_image_url, cover_video_url,
        author_name, author_avatar_url, category, tags,
        view_count, published_at, content
      `)
      .eq('status', 'published')
      .order('published_at', { ascending: false })
      .range(offset, offset + limit - 1);

    if (category && category !== 'all') query = query.eq('category', category);

    const { data, error } = await query;
    if (error) throw error;

    return res.json({ success: true, data: (data || []).map(toCard) });
  } catch (err) {
    return res.status(500).json({ success: false, message: 'Failed to fetch posts' });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /blog/:slug — single published post, for /blog/:slug.
// Opening it does not count as a view: robots and page previews open it too.
// The reader's browser reports the view (POST /:slug/view below).
// ─────────────────────────────────────────────────────────────────────────────
router.get('/:slug', async (req, res) => {
  try {
    const { slug } = req.params;

    const { data, error } = await supabase
      .from('blog_posts')
      .select('*')
      .eq('slug', slug)
      .eq('status', 'published')
      .single();

    if (error || !data) return res.status(404).json({ success: false, message: 'Post not found' });

    // Read next
    const { data: related } = await supabase
      .from('blog_posts')
      .select('id, slug, title, excerpt, category, cover_image_url, view_count, published_at, content')
      .eq('status', 'published')
      .neq('id', data.id)
      .order('published_at', { ascending: false })
      .limit(30);
    // The same topic first, then the newest of the rest.
    const next = (related || []).sort((a, b) => Number(b.category === data.category) - Number(a.category === data.category)).slice(0, 3).map(toCard);

    return res.json({ success: true, data: { ...data, related: next } });
  } catch (err) {
    return res.status(500).json({ success: false, message: 'Failed to fetch post' });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// GET /blog/share/:slug.jpg — the photo shown when the post is shared. The
// website serves it as /share/blog/:slug.jpg?v=…, where v changes with the cover.
// ─────────────────────────────────────────────────────────────────────────────
router.get('/share/:file', async (req, res) => {
  const slug = req.params.file.replace(/\.jpg$/, '');
  try {
    const { data: post, error } = await supabase
      .from('blog_posts').select('cover_image_url').eq('slug', slug).eq('status', 'published').maybeSingle();
    if (error) throw error;
    if (!/^https:\/\//.test(post?.cover_image_url || '')) return res.status(404).json({ success: false, message: 'No photo' });

    const image = await shareImageFor(post.cover_image_url).catch((err) => {
      logger.error('Blog share photo failed', { slug, error: err.message });
      return null;
    });
    // Better a heavy photo than none.
    if (!image) return res.set('Cache-Control', 'public, max-age=300').redirect(302, post.cover_image_url);
    res.set({
      'Content-Type': 'image/jpeg',
      'Cache-Control': 'public, max-age=86400',
      'CDN-Cache-Control': 'public, max-age=2592000',
      'Cross-Origin-Resource-Policy': 'cross-origin',
    });
    return res.send(image);
  } catch (err) {
    return res.status(500).json({ success: false, message: 'Photo not available' });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// POST /blog/:slug/view — one reader has the article open. The website sends it
// once per browser per post, after a few seconds on the page.
// ─────────────────────────────────────────────────────────────────────────────
const BOT = /bot|crawl|spider|slurp|preview|headless|lighthouse|facebookexternalhit|whatsapp/i;
// Many phones share one address on mobile networks, so this is generous.
const viewLimiter = rateLimit({ windowMs: 15 * 60_000, max: 60, standardHeaders: true, legacyHeaders: false, message: { success: false, message: 'Too many requests.' } });

router.post('/:slug/view', viewLimiter, async (req, res) => {
  try {
    const robot = BOT.test(req.get('user-agent') || 'bot');
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const { data: post, error } = await supabase
        .from('blog_posts').select('id, view_count').eq('slug', req.params.slug).eq('status', 'published').maybeSingle();
      if (error) throw error;
      if (!post) return res.status(404).json({ success: false, message: 'Post not found' });
      const count = post.view_count || 0;
      if (robot) return res.json({ success: true, data: { view_count: count } });

      // Only write if nobody else was counted in between; otherwise read again.
      const write = supabase.from('blog_posts').update({ view_count: count + 1 }).eq('id', post.id);
      const { data: saved, error: failed } = await (post.view_count == null ? write.is('view_count', null) : write.eq('view_count', count)).select('id');
      if (failed) throw failed;
      if (saved?.length) return res.json({ success: true, data: { view_count: count + 1 } });
    }
    return res.status(503).json({ success: false, message: 'Busy, please try again' });
  } catch (err) {
    return res.status(500).json({ success: false, message: 'Could not count the view' });
  }
});

export default router;