// services/umrahWaitlistAdmin.service.js — Superadmin → Umrah Waiting List
import { codesReady } from './umrahWaitlistPhone.service.js';
import { supabaseAdmin } from '../config/supabase.js';
import { notifyUser } from './passportReview.service.js';
import { notifyProfile, templateSid } from './whatsappNotify.js';
import { sendBrandedEmail, escapeEmailHtml as esc } from './email.service.js';
import logger from '../config/logger.js';
import { CONFIRMED, WaitlistError, entryView, must, passportName, passportView, travellersOf } from './umrahWaitlist.service.js';

export const WAITLIST_FILTERS = ['all', 'with_passport', 'no_passport', 'to_check', 'not_told'];
const PAGE = 30;

async function all(table, cols, order) {
  const out = [];
  for (let from = 0; ; from += 1000) {
    const page = must(await supabaseAdmin.from(table).select(cols).order(order, { ascending: false }).range(from, from + 999)) || [];
    out.push(...page);
    if (page.length < 1000) return out;
  }
}
const chunks = (list, n) => Array.from({ length: Math.ceil(list.length / n) }, (_, i) => list.slice(i * n, i * n + n));

export async function listWaitlist({ filter = 'all', page = 1, search = '' } = {}) {
  const [entries, passports] = await Promise.all([
    all('umrah_waitlist', '*', 'created_at'),
    all('umrah_waitlist_passports', 'id, waitlist_id, traveler_index, verification_status, surname, given_names, passport_number, nationality, date_of_birth, passport_expiry, review_note, confirmed_at, created_at', 'created_at'),
  ]);
  const byList = new Map();
  for (const p of passports) if (p.verification_status !== 'draft') byList.set(p.waitlist_id, [...(byList.get(p.waitlist_id) || []), p]);
  const saved = (e) => (byList.get(e.id) || []).filter((p) => CONFIRMED.has(p.verification_status)).length;
  const is = {
    all: () => true,
    with_passport: (e) => saved(e) > 0,
    no_passport: (e) => saved(e) === 0,
    to_check: (e) => (byList.get(e.id) || []).some((p) => p.verification_status === 'manual_review'),
    not_told: (e) => !e.reopened_notified_at,
  };
  const counts = Object.fromEntries(WAITLIST_FILTERS.map((f) => [f, entries.filter(is[f]).length]));

  const months = {};
  for (const e of entries) months[e.travel_when] = (months[e.travel_when] || 0) + 1;
  const budgets = entries.map((e) => Number(e.budget_usd)).sort((a, b) => a - b);
  const summary = {
    people: entries.length, travellers: entries.reduce((n, e) => n + travellersOf(e), 0),
    passports: entries.reduce((n, e) => n + saved(e), 0),
    medianBudgetUsd: budgets.length ? budgets[Math.floor((budgets.length - 1) / 2)] : null,
    months: Object.entries(months).map(([when, people]) => ({ when, people })).sort((a, b) => b.people - a.people).slice(0, 6),
    whatsappReady: { received: !!templateSid('waitlist_passport_received'), open: !!templateSid('waitlist_umrah_open'), links: !!templateSid('waitlist_activate') && !!templateSid('waitlist_open_link'), codes: codesReady() },
  };

  let rows = entries.filter(is[filter]);
  const profiles = new Map();
  const load = async (list) => {
    for (const ids of chunks(list.map((e) => e.user_id).filter((id) => !profiles.has(id)), 200)) {
      for (const p of must(await supabaseAdmin.from('profiles').select('id, first_name, last_name, email, email_verified').in('id', ids)) || []) profiles.set(p.id, p);
    }
  };
  const nameOf = (e) => { const p = profiles.get(e.user_id); return [p?.first_name, p?.last_name].filter(Boolean).join(' '); };
  const q = String(search || '').trim().toLowerCase().slice(0, 80);
  if (q) {
    await load(rows);
    rows = rows.filter((e) => [nameOf(e), profiles.get(e.user_id)?.email, e.phone, ...(byList.get(e.id) || []).map(passportName)]
      .some((v) => String(v || '').toLowerCase().includes(q)));
  }
  const pages = Math.max(1, Math.ceil(rows.length / PAGE));
  const at = Math.min(Math.max(1, Number(page) || 1), pages);
  const shown = rows.slice((at - 1) * PAGE, at * PAGE);
  await load(shown);
  return {
    counts, summary, page: at, pages,
    data: shown.map((e) => ({
      id: e.id, name: nameOf(e) || 'Pilgrim', email: profiles.get(e.user_id)?.email || null, accountConfirmed: !!profiles.get(e.user_id)?.email_verified, ...entryView(e), reopenResult: e.reopen_result || null,
      passports: (byList.get(e.id) || []).sort((a, b) => a.traveler_index - b.traveler_index)
        .map((p) => ({ ...passportView(p, e.travel_when), passportNumber: p.passport_number, dateOfBirth: p.date_of_birth })),
    })),
  };
}

export async function loadPassport(id) {
  const row = must(await supabaseAdmin.from('umrah_waitlist_passports').select('*').eq('id', id).maybeSingle());
  if (!row || row.verification_status === 'draft') throw new WaitlistError('Passport not found.', 404);
  return row;
}

export async function markPassportOk(id) {
  const row = await loadPassport(id);
  must(await supabaseAdmin.from('umrah_waitlist_passports').update({ verification_status: 'verified', review_note: null, updated_at: new Date().toISOString() }).eq('id', id));
  return row;
}

/** Ask the pilgrim for a new photo, saying why. */
export async function askForNewPhoto(id, rawReason) {
  const reason = String(rawReason || '').replace(/\s+/g, ' ').trim().slice(0, 300);
  if (reason.length < 5) throw new WaitlistError('Say what the pilgrim should fix.');
  const row = await loadPassport(id);
  must(await supabaseAdmin.from('umrah_waitlist_passports').update({ verification_status: 'rejected', review_note: reason, updated_at: new Date().toISOString() }).eq('id', id));
  const traveler = passportName(row);
  await notifyUser(row.user_id, { type: 'waitlist_passport_again', title: `New passport photo needed: ${traveler}`, body: reason });
  const { data: profile } = await supabaseAdmin.from('profiles').select('first_name, email').eq('id', row.user_id).maybeSingle();
  const name = profile?.first_name || 'there';
  const full = /[.!?]$/.test(reason) ? reason : `${reason}.`;
  await notifyProfile('passport_rejected', row.user_id, { name, traveler, reason: full });
  if (profile?.email) {
    const url = `${(process.env.FRONTEND_URL || process.env.APP_URL || 'https://www.umrahmarket.net').replace(/\/+$/, '')}/client/dashboard?tab=waitlist`;
    try {
      await sendBrandedEmail({
        to: profile.email, subject: 'Please add a new passport photo',
        bodyHtml: `<p style="font-size:15px;color:#374151">Assalamu alaikum ${esc(name)},</p><p style="font-size:15px;color:#374151">We need a new photo of the passport for <strong>${esc(traveler)}</strong>: ${esc(full)}</p><p><a href="${esc(url)}" style="display:inline-block;background:#059669;color:#fff;text-decoration:none;font-weight:600;padding:12px 22px;border-radius:10px">Add a new photo</a></p>`,
        text: `Assalamu alaikum ${name},\n\nWe need a new photo of the passport for ${traveler}: ${full}\n\nAdd it here: ${url}`,
      });
    } catch (err) { logger.error('[waitlist] new photo email failed', { error: err.message }); }
  }
  return row;
}
