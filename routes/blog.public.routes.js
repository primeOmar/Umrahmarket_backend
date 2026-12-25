import express from 'express';
import { supabaseAdmin as supabase } from '../config/supabase.js';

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
// Best-effort view_count increment — never blocks or fails the response.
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

    supabase
      .from('blog_posts')
      .update({ view_count: (data.view_count || 0) + 1 })
      .eq('id', data.id)
      .then(() => {})
      .catch(() => {});

    // Read next
    const { data: related } = await supabase
      .from('blog_posts')
      .select('id, slug, title, excerpt, category, cover_image_url, published_at, content')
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

export default router;