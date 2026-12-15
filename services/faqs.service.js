// services/faqs.service.js
// Chat FAQs: the answers the public chat widget shows without a person.
// Superadmin manages them (Superadmin → FAQs); visitors only ever get the
// active ones, through a small cached public list.
//
// Table: chat_faqs (sql/2026-12-15_chat_faqs.sql).
import { supabaseAdmin } from '../config/supabase.js';

export class FaqError extends Error {
  constructor(message, status = 400, code = undefined) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const TABLE = 'chat_faqs';
const SELECT = 'id, question, answer, strong_keywords, keywords, phrases, active, sort_order, created_at, updated_at';
const PUBLIC_CACHE_MS = 60_000;
const MAX_TERMS = 30;
const MAX_TERM_LEN = 60;

// Postgres says 42P01; Supabase's API (PostgREST) says PGRST205 "Could not find
// the table ... in the schema cache". A missing column (old table) is 42703 / PGRST204.
const MISSING_CODES = new Set(['42P01', 'PGRST205', '42703', 'PGRST204']);
const isMissingTable = (err) => MISSING_CODES.has(err?.code)
  || /chat_faqs.*(does not exist|schema cache)|schema cache.*chat_faqs/i.test(String(err?.message || ''));
const logDbError = (where, err) => console.error(`[faqs] ${where}:`, err?.code || '-', err?.message || err, err?.hint || '');
const dbError = (err, fallback) => {
  logDbError(fallback, err);
  return isMissingTable(err)
    ? new FaqError('FAQs are not set up yet: run sql/2026-12-15_chat_faqs.sql in the Supabase SQL editor, then reload the page.', 503, 'MIGRATION_REQUIRED')
    : new FaqError(`${fallback}${err?.code ? ` (database error ${err.code})` : ''}`, 500);
};

let publicCache = { at: 0, rows: null };
export const invalidateFaqCache = () => { publicCache = { at: 0, rows: null }; };

// ── Shape ───────────────────────────────────────────────────────────────────
export const toApi = (r) => ({
  id: r.id,
  question: r.question,
  answer: r.answer,
  strongKeywords: r.strong_keywords || [],
  keywords: r.keywords || [],
  phrases: r.phrases || [],
  active: r.active !== false,
  sortOrder: r.sort_order ?? 0,
  createdAt: r.created_at,
  updatedAt: r.updated_at,
});

// ── Validation ──────────────────────────────────────────────────────────────
const cleanText = (v) => String(v ?? '')
  .replace(/<[^>]*>/g, '')                       // plain text only
  .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
  .replace(/\r\n?/g, '\n')
  .trim();

function cleanTerms(value, label) {
  const list = Array.isArray(value) ? value : String(value ?? '').split(',');
  const out = [...new Set(list
    .map((t) => cleanText(t).toLowerCase().replace(/\s+/g, ' '))
    .filter(Boolean))];
  if (out.length > MAX_TERMS) throw new FaqError(`${label}: at most ${MAX_TERMS} entries`, 422);
  if (out.some((t) => t.length > MAX_TERM_LEN)) throw new FaqError(`${label}: each entry must be at most ${MAX_TERM_LEN} characters`, 422);
  return out;
}

export function validateFaq(body = {}) {
  const question = cleanText(body.question).replace(/\s+/g, ' ');
  const answer = cleanText(body.answer);
  if (question.length < 5 || question.length > 300) throw new FaqError('The question must be 5–300 characters', 422);
  if (answer.length < 5 || answer.length > 3000) throw new FaqError('The answer must be 5–3000 characters', 422);
  const strongKeywords = cleanTerms(body.strongKeywords, 'Strong keywords');
  const keywords = cleanTerms(body.keywords, 'Keywords');
  const phrases = cleanTerms(body.phrases, 'Phrases');
  if (!strongKeywords.length && !keywords.length && !phrases.length) {
    throw new FaqError('Add at least one keyword or phrase so the chat can find this answer', 422);
  }
  const sortOrder = Number.isFinite(Number(body.sortOrder)) ? Math.max(0, Math.min(100000, Math.round(Number(body.sortOrder)))) : undefined;
  return {
    question, answer,
    strong_keywords: strongKeywords, keywords, phrases,
    active: body.active === undefined ? true : body.active === true || body.active === 'true',
    ...(sortOrder !== undefined ? { sort_order: sortOrder } : {}),
  };
}

// ── Superadmin ──────────────────────────────────────────────────────────────
export async function listAllFaqs() {
  const { data, error } = await supabaseAdmin.from(TABLE).select(SELECT)
    .order('sort_order', { ascending: true }).order('created_at', { ascending: true });
  if (error) throw dbError(error, 'Could not load FAQs');
  return (data || []).map(toApi);
}

export async function createFaq(body, superadminId) {
  const fields = validateFaq(body);
  const now = new Date().toISOString();
  const { data, error } = await supabaseAdmin.from(TABLE)
    .insert({ ...fields, created_by: String(superadminId ?? ''), updated_by: String(superadminId ?? ''), created_at: now, updated_at: now })
    .select(SELECT).single();
  if (error) throw dbError(error, 'Could not save the FAQ');
  invalidateFaqCache();
  return toApi(data);
}

export async function updateFaq(id, body, superadminId) {
  const fields = validateFaq(body);
  const { data, error } = await supabaseAdmin.from(TABLE)
    .update({ ...fields, updated_by: String(superadminId ?? ''), updated_at: new Date().toISOString() })
    .eq('id', id).select(SELECT);
  if (error) throw dbError(error, 'Could not save the FAQ');
  if (!data?.length) throw new FaqError('FAQ not found', 404);
  invalidateFaqCache();
  return toApi(data[0]);
}

export async function toggleFaq(id, superadminId) {
  const { data: row, error } = await supabaseAdmin.from(TABLE).select('id, active').eq('id', id).maybeSingle();
  if (error) throw dbError(error, 'Could not update the FAQ');
  if (!row) throw new FaqError('FAQ not found', 404);
  const { data, error: upErr } = await supabaseAdmin.from(TABLE)
    .update({ active: !row.active, updated_by: String(superadminId ?? ''), updated_at: new Date().toISOString() })
    .eq('id', id).select(SELECT);
  if (upErr || !data?.length) throw dbError(upErr, 'Could not update the FAQ');
  invalidateFaqCache();
  return toApi(data[0]);
}

export async function deleteFaq(id) {
  const { data, error } = await supabaseAdmin.from(TABLE).delete().eq('id', id).select('id');
  if (error) throw dbError(error, 'Could not delete the FAQ');
  if (!data?.length) throw new FaqError('FAQ not found', 404);
  invalidateFaqCache();
  return { id };
}

// ── Public (chat widget) ────────────────────────────────────────────────────
/** Active FAQs only, cached 60 s. Missing table → empty list (chat still works). */
export async function listPublicFaqs({ now = Date.now() } = {}) {
  if (publicCache.rows && now - publicCache.at < PUBLIC_CACHE_MS) return publicCache.rows;
  const { data, error } = await supabaseAdmin.from(TABLE).select(SELECT)
    .eq('active', true).order('sort_order', { ascending: true }).order('created_at', { ascending: true });
  if (error) {
    if (isMissingTable(error)) { logDbError('public list (table missing)', error); return []; }
    throw dbError(error, 'Could not load FAQs');
  }
  const rows = (data || []).map((r) => {
    const { active, createdAt, ...pub } = toApi(r); // eslint-disable-line no-unused-vars
    return pub;
  });
  publicCache = { at: now, rows };
  return rows;
}
