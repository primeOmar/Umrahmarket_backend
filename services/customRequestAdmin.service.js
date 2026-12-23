// services/customRequestAdmin.service.js
// Superadmin view of client custom package requests.
//
//   notifySuperadminsNewCustomRequest(requestId)
//     Called (not awaited) by inquiries.controller → createRequest. Emails every
//     active superadmin (superadmin_credentials.email) plus any personal
//     addresses in SUPERADMIN_ALERT_EMAILS (comma separated), and sends the
//     admin WhatsApp alert. Never throws: a failed alert must not fail the
//     client's request.
//
//   listCustomRequestsForAdmin({ status, limit })
//     Requests with the client's name, email and phone, the full details, who
//     it went to, and every agent reply. Used by routes/customRequestsAdmin.routes.js.
//
// Agents still see requests without the client's identity; only superadmins
// get the contact details.
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { sendBrandedEmail, escapeEmailHtml as esc } from './email.service.js';
import { notifyAdmins } from './whatsappNotify.js';

const SITE = () => (process.env.FRONTEND_URL || process.env.APP_URL || 'https://www.umrahmarket.net').replace(/\/+$/, '');
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const ROUTE_LABEL = { makkah: 'Makkah only', makkah_madinah: 'Makkah & Madinah', makkah_madinah_jeddah: 'Makkah, Madinah & Jeddah' };
export const GROUP_LABEL = { family: 'Family', friends: 'Friends', couple: 'Couple', solo: 'Solo', group: 'Larger group', other: 'Other' };
export const REQUEST_FILTERS = ['open', 'accepted', 'closed', 'all'];

export const refCode = (id) => String(id || '').slice(0, 6).toUpperCase();
const personName = (p) => [p?.first_name, p?.last_name].filter(Boolean).join(' ') || null;
const agentLabel = (p) => p?.company_name || personName(p) || 'Agent';

function monthLabel(ym) {
  if (!/^\d{4}-\d{2}$/.test(ym || '')) return null;
  const [y, m] = ym.split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, 1)).toLocaleDateString('en-GB', { month: 'long', year: 'numeric', timeZone: 'UTC' });
}

/** The request details as [label, value] pairs, in reading order. Empty values are left out. */
export function describeDetails(d = {}) {
  const travellers = [
    d.adults != null && `${d.adults} adult${d.adults === 1 ? '' : 's'}`,
    d.children && `${d.children} child${d.children === 1 ? '' : 'ren'}`,
    d.infants && `${d.infants} infant${d.infants === 1 ? '' : 's'}`,
  ].filter(Boolean).join(', ');
  const stars = [d.makkah_stars && `${d.makkah_stars}★ Makkah`, d.madinah_stars && `${d.madinah_stars}★ Madinah`].filter(Boolean).join(' · ');
  const budget = d.budget
    ? `${d.budget_currency || 'USD'} ${Number(d.budget).toLocaleString('en-US')} ${d.budget_per_person === false ? 'total' : 'per person'}`
    : null;
  return [
    ['Travel month', monthLabel(d.travel_month) ? `${monthLabel(d.travel_month)}${d.flexible_dates ? ' (flexible)' : ''}` : (d.flexible_dates ? 'Flexible' : null)],
    ['Travellers', travellers || null],
    ['Travelling as', GROUP_LABEL[d.group_type] || null],
    ['Route', ROUTE_LABEL[d.route] || null],
    ['Nights', d.nights ? String(d.nights) : null],
    ['Hotel stars', stars || null],
    ['Hotel wishes', d.hotel_preference || null],
    ['Budget', budget],
    ['Notes', d.notes || null],
  ].filter(([, v]) => v);
}

/** Active superadmin login emails + personal addresses from SUPERADMIN_ALERT_EMAILS. */
export async function superadminAlertEmails() {
  const extra = String(process.env.SUPERADMIN_ALERT_EMAILS || '')
    .split(/[,;\s]+/).map((e) => e.trim().toLowerCase()).filter((e) => EMAIL_RE.test(e));
  let fromDb = [];
  try {
    const { data, error } = await supabaseAdmin.from('superadmin_credentials').select('email, status');
    if (error) throw error;
    fromDb = (data || []).filter((a) => a.status === 'active' && a.email).map((a) => String(a.email).trim().toLowerCase());
  } catch (err) {
    logger.error('[custom-request-admin] could not load superadmins', { error: err.message });
  }
  return [...new Set([...fromDb, ...extra])].filter((e) => EMAIL_RE.test(e));
}

function buildEmail({ ref, client, audience, agentCount, agentNames, details, createdAt }) {
  const rows = describeDetails(details);
  const contact = [
    ['Name', client.name || '—'],
    ['Email', client.email || '—'],
    ['Phone', client.phone || '—'],
  ];
  const sentTo = audience === 'all'
    ? `All approved agents (${agentCount})`
    : `${agentCount} selected agent${agentCount === 1 ? '' : 's'}${agentNames.length ? `: ${agentNames.join(', ')}` : ''}`;
  const url = `${SITE()}/superadmin/dashboard?tab=customrequests`;
  const table = (pairs) => `<table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;border-collapse:collapse;margin:0 0 16px">${pairs.map(([k, v]) => `
      <tr><td style="padding:6px 10px 6px 0;font-size:13px;color:#6b7280;vertical-align:top;width:130px">${esc(k)}</td>
      <td style="padding:6px 0;font-size:14px;color:#111827;white-space:pre-wrap">${esc(v)}</td></tr>`).join('')}</table>`;

  const bodyHtml = `
    <h2 style="margin:0 0 6px;font-size:20px;color:#064e3b">New custom package request #${esc(ref)}</h2>
    <p style="margin:0 0 16px;font-size:14px;color:#6b7280">Received ${esc(new Date(createdAt || Date.now()).toUTCString())}</p>
    <h3 style="margin:0 0 6px;font-size:15px;color:#111827">Client</h3>
    ${table(contact)}
    <h3 style="margin:0 0 6px;font-size:15px;color:#111827">What they want</h3>
    ${rows.length ? table(rows) : '<p style="margin:0 0 16px;font-size:14px;color:#374151">The client left the details open for agents to suggest.</p>'}
    <h3 style="margin:0 0 6px;font-size:15px;color:#111827">Sent to</h3>
    <p style="margin:0 0 16px;font-size:14px;color:#374151">${esc(sentTo)}</p>
    <p style="margin:0 0 16px;font-size:13px;color:#6b7280">Agents see the request without the client's name or contact details.</p>
    <p style="margin:18px 0 0"><a href="${esc(url)}" style="display:inline-block;background:#059669;color:#fff;text-decoration:none;font-weight:600;padding:11px 20px;border-radius:10px">Open custom requests</a></p>`;

  const text = [
    `New custom package request #${ref}`,
    '', 'Client', ...contact.map(([k, v]) => `${k}: ${v}`),
    '', 'What they want', ...(rows.length ? rows.map(([k, v]) => `${k}: ${v}`) : ['Left open for agents to suggest.']),
    '', `Sent to: ${sentTo}`,
    '', `Open custom requests: ${url}`,
  ].join('\n');

  return {
    subject: `[UmrahMarket] New custom request #${ref} from ${client.name || client.email || 'a client'}`,
    preheader: rows.slice(0, 3).map(([, v]) => v).join(' · ') || 'A client sent a custom package request',
    bodyHtml,
    text,
  };
}

// Signed-in client → profile. Older guest requests → the email/WhatsApp they gave.
function clientContact(profile, reqRow) {
  if (profile) return { name: personName(profile), email: profile.email || null, phone: profile.phone || null, guest: false };
  const guest = !reqRow?.client_id;
  return { name: guest ? 'Guest (no account)' : null, email: reqRow?.guest_email || null, phone: reqRow?.guest_whatsapp || null, guest };
}

export async function notifySuperadminsNewCustomRequest(requestId) {
  try {
    const { data: reqRow, error } = await supabaseAdmin.from('custom_package_requests')
      .select('id, client_id, audience, details, status, created_at, guest_email, guest_whatsapp').eq('id', requestId).maybeSingle();
    if (error) throw error;
    if (!reqRow) return { ok: false, reason: 'not_found' };

    const [{ data: client }, { data: rcps }] = await Promise.all([
      reqRow.client_id
        ? supabaseAdmin.from('profiles').select('id, first_name, last_name, email, phone').eq('id', reqRow.client_id).maybeSingle()
        : { data: null },
      supabaseAdmin.from('custom_request_recipients').select('agent_id').eq('request_id', reqRow.id),
    ]);
    const agentIds = [...new Set((rcps || []).map((r) => r.agent_id).filter(Boolean))];
    let agentNames = [];
    if (reqRow.audience !== 'all' && agentIds.length && agentIds.length <= 10) {
      const { data: agents } = await supabaseAdmin.from('profiles').select('id, company_name, first_name, last_name').in('id', agentIds);
      agentNames = (agents || []).map(agentLabel);
    }

    const ref = refCode(reqRow.id);
    const who = clientContact(client, reqRow);
    const recipients = await superadminAlertEmails();
    const mail = buildEmail({
      ref, client: who, audience: reqRow.audience, agentCount: agentIds.length, agentNames,
      details: reqRow.details || {}, createdAt: reqRow.created_at,
    });

    const results = await Promise.allSettled(recipients.map((to) => sendBrandedEmail({ to, ...mail })));
    const sent = results.filter((r) => r.status === 'fulfilled').length;
    results.forEach((r, i) => {
      if (r.status === 'rejected') logger.error('[custom-request-admin] email failed', { to: recipients[i], ref, error: r.reason?.message });
    });

    const summary = describeDetails(reqRow.details || {}).filter(([k]) => ['Travel month', 'Travellers', 'Budget'].includes(k)).map(([, v]) => v).join(', ');
    await notifyAdmins('admin_action_required', {
      item: `Custom request #${ref}`,
      details: `${who.name || 'A client'} sent a custom package request${summary ? ` (${summary})` : ''}.`,
    });

    logger.info('[custom-request-admin] superadmins notified', { ref, emails: sent, of: recipients.length });
    return { ok: sent > 0, sent, recipients: recipients.length };
  } catch (err) {
    logger.error('[custom-request-admin] notify failed', { requestId, error: err.message });
    return { ok: false, error: err.message };
  }
}

export class CustomRequestAdminError extends Error {
  constructor(message, status = 500) { super(message); this.status = status; }
}

export async function listCustomRequestsForAdmin({ status = 'open', limit = 100 } = {}) {
  const f = REQUEST_FILTERS.includes(status) ? status : 'open';
  let q = supabaseAdmin.from('custom_package_requests')
    .select('id, client_id, audience, details, status, created_at, updated_at, guest_email, guest_whatsapp');
  if (f !== 'all') q = q.eq('status', f);
  const { data: reqs, error } = await q.order('created_at', { ascending: false }).limit(Math.min(200, limit));
  if (error) throw new CustomRequestAdminError('Could not load custom requests');

  const counts = {};
  await Promise.all(['open', 'accepted', 'closed'].map(async (s) => {
    const { count } = await supabaseAdmin.from('custom_package_requests').select('id', { count: 'exact', head: true }).eq('status', s);
    counts[s] = count || 0;
  }));
  const rows = reqs || [];
  if (!rows.length) return { counts, data: [] };

  const { data: rcps, error: rErr } = await supabaseAdmin.from('custom_request_recipients')
    .select('id, request_id, agent_id, status, message, price, package_id, offer, client_decision, responded_at')
    .in('request_id', rows.map((r) => r.id));
  if (rErr) throw new CustomRequestAdminError('Could not load request replies');

  const responders = [...new Set((rcps || []).filter((r) => r.status === 'responded' || r.status === 'declined').map((r) => r.agent_id))];
  const clientIds = [...new Set(rows.map((r) => r.client_id).filter(Boolean))];
  const peopleIds = [...new Set([...clientIds, ...responders])];
  const { data: people } = peopleIds.length
    ? await supabaseAdmin.from('profiles').select('id, first_name, last_name, email, phone, company_name, agent_number').in('id', peopleIds)
    : { data: [] };
  const P = new Map((people || []).map((p) => [p.id, p]));

  return {
    counts,
    data: rows.map((r) => {
      const mine = (rcps || []).filter((x) => x.request_id === r.id);
      const c = r.client_id ? P.get(r.client_id) : null;
      return {
        id: r.id,
        ref: refCode(r.id),
        status: r.status,
        audience: r.audience,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
        client: { id: r.client_id || null, ...clientContact(c, r) },
        details: r.details || {},
        detailRows: describeDetails(r.details || {}),
        stats: {
          sentTo: mine.length,
          viewed: mine.filter((x) => x.status !== 'new').length,
          responded: mine.filter((x) => x.status === 'responded').length,
          declined: mine.filter((x) => x.status === 'declined').length,
        },
        responses: mine.filter((x) => x.status === 'responded' || x.status === 'declined')
          .sort((a, b) => String(b.responded_at || '').localeCompare(String(a.responded_at || '')))
          .map((x) => {
            const a = P.get(x.agent_id) || {};
            return {
              id: x.id,
              agentId: x.agent_id,
              agentName: agentLabel(a),
              agentNumber: a.agent_number ?? null,
              status: x.status,
              message: x.message || null,
              price: x.price ?? null,
              packageId: x.package_id || null,
              offer: x.offer || null,
              clientDecision: x.client_decision || null,
              respondedAt: x.responded_at || null,
            };
          }),
      };
    }),
  };
}
