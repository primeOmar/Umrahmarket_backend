// services/customRequestLifecycle.service.js
// When a client's custom package request stops being visible to agents.
//
//   open      every approved agent it was sent to can see it and reply
//   accepted  the client accepted an offer (only that agent keeps seeing it)
//   closed    the client booked a package after sending the request
//
// Bookings are created in several places (PesaPal, Paystack, both M-Pesa
// flows, deposit plans, savings), so instead of adding a call to each payment
// path the open requests are checked against confirmed bookings when read.
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';

const PAGE = 1000;  // PostgREST returns at most 1000 rows per call
const CHUNK = 150;  // ids per .in(): longer lists make the URL too long

export async function inChunks(ids, fn) {
  const out = [];
  for (let i = 0; i < ids.length; i += CHUNK) out.push(...(await fn(ids.slice(i, i + CHUNK))));
  return out;
}

export async function allPages(build) {
  const out = [];
  for (let from = 0; ; from += PAGE) {
    const { data, error } = await build().range(from, from + PAGE - 1);
    if (error) throw error;
    out.push(...(data ?? []));
    if (!data || data.length < PAGE) return out;
  }
}

/**
 * Closes the given open requests whose client has a confirmed booking made
 * after the request. Returns the ones still open. If the check fails they all
 * stay open: a request must never be hidden because of a lookup error.
 */
export async function closeBookedRequests(requests) {
  const mine = requests.filter((r) => r.client_id);
  if (!mine.length) return requests;
  try {
    const oldest = mine.reduce((m, r) => (Date.parse(r.created_at) < Date.parse(m) ? r.created_at : m), mine[0].created_at);
    const bookings = await inChunks([...new Set(mine.map((r) => r.client_id))], (ids) => allPages(() =>
      supabase.from('bookings').select('id, user_id, created_at')
        .in('user_id', ids).eq('status', 'confirmed').gte('created_at', oldest).order('id', { ascending: true })));
    const latest = new Map();
    for (const b of bookings) latest.set(b.user_id, Math.max(latest.get(b.user_id) ?? 0, Date.parse(b.created_at) || 0));

    const booked = new Set(mine.filter((r) => (latest.get(r.client_id) ?? 0) > Date.parse(r.created_at)).map((r) => r.id));
    if (!booked.size) return requests;
    await inChunks([...booked], async (ids) => {
      const { error } = await supabase.from('custom_package_requests')
        .update({ status: 'closed', updated_at: new Date().toISOString() }).in('id', ids).eq('status', 'open');
      if (error) throw error;
      return [];
    });
    return requests.filter((r) => !booked.has(r.id));
  } catch (e) {
    logger.error('Custom requests: booking check failed', { error: e?.message });
    return requests;
  }
}

/** Every open request (one client's when clientId is given), newest first, booked ones closed. */
export async function loadOpenRequests({ clientId = null } = {}) {
  const rows = await allPages(() => {
    const q = supabase.from('custom_package_requests')
      .select('id, client_id, guest_whatsapp, audience, details, status, created_at, updated_at').eq('status', 'open');
    return (clientId ? q.eq('client_id', clientId) : q).order('created_at', { ascending: false });
  });
  return closeBookedRequests(rows);
}

/** Saves { request_id, agent_id, status } rows; pairs that already exist are left as they are. */
export async function addRecipients(rows) {
  if (!rows.length) return;
  const { error } = await supabase.from('custom_request_recipients')
    .upsert(rows, { onConflict: 'request_id,agent_id', ignoreDuplicates: true });
  if (!error) return;
  // 42P10: the table has no unique (request_id, agent_id) constraint.
  if (error.code !== '42P10') throw error;
  const { error: insErr } = await supabase.from('custom_request_recipients').insert(rows);
  if (insErr) throw insErr;
}
