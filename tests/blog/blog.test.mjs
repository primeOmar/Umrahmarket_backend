// Blog: layouts, saving before the SQL is run, reading time and "read next".
import { test, mock, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

const APP = (p) => new URL(`../../${p}`, import.meta.url).href;
let rows = [];
let hasLayout = true;
const writes = [];
const from = () => {
  const q = { filters: [], neqs: [], row: null, single: false, lim: Infinity };
  const run = async () => {
    if (q.row) {
      writes.push(q.row);
      if (q.many) {
        const hit = rows.filter((r) => q.filters.every(([k, v]) => (r[k] ?? null) === v));
        hit.forEach((r) => Object.assign(r, q.row));
        return { data: hit.map((r) => ({ id: r.id })), error: null };
      }
      if (!hasLayout && 'layout' in q.row) return { data: null, error: { code: 'PGRST204', message: "no 'layout' column" } };
      const old = rows.find((r) => q.filters.every(([k, v]) => r[k] === v) && q.filters.length);
      const saved = old ? Object.assign(old, q.row) : { id: `p${rows.length + 1}`, ...q.row };
      if (!old) rows.push(saved);
      return { data: { ...saved }, error: null };
    }
    const out = rows.filter((r) => q.filters.every(([k, v]) => r[k] === v) && q.neqs.every(([k, v]) => r[k] !== v)).slice(0, q.lim);
    return q.single ? { data: out[0] ? { ...out[0] } : null, error: out[0] || q.maybe ? null : { code: 'PGRST116' } } : { data: out, error: null };
  };
  const api = {
    select: (c) => { if (q.row && c === 'id') q.many = true; return api; }, maybeSingle: () => { q.single = q.maybe = true; return api; }, order: () => api, ilike: () => api, single: () => { q.single = true; return api; },
    range: (a, b) => { q.lim = b - a + 1; return api; }, limit: (n) => { q.lim = n; return api; },
    eq: (k, v) => { q.filters.push([k, v]); return api; }, is: (k, v) => { q.filters.push([k, v]); return api; }, neq: (k, v) => { q.neqs.push([k, v]); return api; },
    insert: (row) => { q.row = row; return api; }, update: (row) => { q.row = row; return api; },
    then: (ok, no) => run().then(ok, no), catch: () => api,
  };
  return api;
};
const audit = { insert: async () => ({}) };
mock.module(APP('config/supabase.js'), { namedExports: { supabaseAdmin: { from: (t) => (t === 'blog_posts' ? from() : audit) } } });
mock.module(APP('config/logger.js'), { defaultExport: { error() {} }, namedExports: { logFileUpload() {}, logSuspiciousActivity() {} } });
mock.module(APP('routes/superadmin_routes.js'), { namedExports: { authenticateSuperadmin: (_q, _s, next) => next() } });
const admin = (await import(APP('routes/blog.routes.js'))).default;
const open = (await import(APP('routes/blog.public.routes.js'))).default;

async function hit(router, method, path, { body = {}, params = {}, query = {}, agent = 'Mozilla/5.0 Chrome' } = {}) {
  const layer = router.stack.find((l) => l.route?.path === path && l.route.methods[method]);
  const res = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } };
  await layer.route.stack.at(-1).handle({ body, params, query, get: () => agent, superadmin: { id: 'sa' } }, res);
  return res;
}
const POST = { title: 'Hello Umrah', content: 'word '.repeat(660), status: 'published' };
beforeEach(() => { rows = []; writes.length = 0; hasLayout = true; });

test('the chosen layout is saved and changed; an unknown one is ignored', async () => {
  const r = await hit(admin, 'post', '/', { body: { ...POST, layout: 'cover' } });
  assert.deepEqual([r.statusCode, r.body.data.layout, r.body.data.warning], [201, 'cover', undefined]);
  assert.equal((await hit(admin, 'post', '/', { body: { ...POST, layout: 'x' } })).body.data.layout, 'classic');
  await hit(admin, 'put', '/:id', { params: { id: 'p1' }, body: { layout: 'magazine' } });
  assert.equal(rows[0].layout, 'magazine');
  await hit(admin, 'put', '/:id', { params: { id: 'p1' }, body: { layout: '<x>' } });
  assert.equal(rows[0].layout, 'magazine');
});

test('before the SQL is run a post is still saved, with a warning', async () => {
  hasLayout = false;
  const r = await hit(admin, 'post', '/', { body: { ...POST, layout: 'photo' } });
  assert.equal(r.statusCode, 201);
  assert.match(r.body.data.warning, /2026-12-26_blog_layout\.sql/);
  assert.equal(rows.length, 1);
  assert.equal((await hit(admin, 'put', '/:id', { params: { id: 'p1' }, body: { title: 'New', layout: 'classic' } })).body.data.warning, undefined);
  assert.equal(rows[0].title, 'New');
});

test('lists give the reading time, not the whole text; read next puts the same topic first', async () => {
  const add = (id, category) => rows.push({ id, slug: id, title: id, category, status: 'published', content: 'word '.repeat(660) });
  add('a', 'Guides'); add('b', 'News'); add('c', 'News'); add('d', 'Guides'); add('e', 'News');
  rows.push({ id: 'z', slug: 'z', category: 'Guides', status: 'draft', content: '' });
  const list = (await hit(open, 'get', '/', { query: { limit: 'abc', offset: '-4' } })).body.data;
  assert.equal(list.length, 5);
  assert.deepEqual([list[0].reading_minutes, 'content' in list[0]], [3, false]);
  const { related } = (await hit(open, 'get', '/:slug', { params: { slug: 'a' } })).body.data;
  assert.deepEqual(related.map((r) => r.id), ['d', 'b', 'c']);
  assert.equal('content' in related[0], false);
});

test('views: readers count, several at once all count, robots and page loads do not', async () => {
  rows.push({ id: 'a', slug: 'a', status: 'published', view_count: null, content: '' }, { id: 'd', slug: 'd', status: 'draft', view_count: 0 });
  const view = (slug, agent) => hit(open, 'post', '/:slug/view', { params: { slug }, agent });
  assert.equal((await view('a')).body.data.view_count, 1);
  const together = await Promise.all([view('a'), view('a'), view('a')]);
  assert.deepEqual(together.map((r) => r.statusCode), [200, 200, 200]);
  assert.equal(rows[0].view_count, 4);
  await view('a', 'Googlebot/2.1');
  await hit(open, 'get', '/:slug', { params: { slug: 'a' } });
  assert.equal(rows[0].view_count, 4);
  assert.equal((await view('d')).statusCode, 404);
});
