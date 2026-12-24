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
import { loadOpenRequests } from './customRequestLifecycle.service.js';
import { CUSTOM_REQUEST_TEMPLATES } from './whatsappAutoNotify.service.js';
import { CLIENT_OFFER_TEMPLATES, isOfferMessage } from './customOfferNotify.service.js';
import { templateSid } from './whatsappNotify.js';
import { withClientCountry } from './customRequestCountry.service.js';
import { friendlyTwilioError } from './twilioWhatsApp.config.js';

const SITE = () => (process.env.FRONTEND_URL || process.env.APP_URL || 'https://www.umrahmarket.net').replace(/\/+$/, '');
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const ROUTE_LABEL = { makkah: 'Makkah only', makkah_madinah: 'Makkah & Madinah', makkah_madinah_jeddah: 'Makkah, Madinah & Jeddah' };
export const GROUP_LABEL = { family: 'Family', friends: 'Friends', couple: 'Couple', solo: 'Solo', group: 'Larger group', other: 'Other' };
export const REQUEST_FILTERS = ['open', 'accepted', 'closed', 'all'];

// Agents who replied first, then those who looked, then those who have not opened it.
const RECIPIENT_ORDER = { responded: 0, declined: 1, viewed: 2, new: 3 };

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
    ['Client from', d.client_country || null],
    ['Quote for', d.about_package?.name || null],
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
    : `${agentCount} selected agent${agentCount === 1 ? '' : 's'}`;
  const shownNames = agentNames.slice(0, EMAIL_AGENT_NAMES);
  const moreNames = agentNames.length - shownNames.length;
  const namesLine = shownNames.length ? `${shownNames.join(', ')}${moreNames > 0 ? ` and ${moreNames} more` : ''}` : '';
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
    <p style="margin:0 0 6px;font-size:14px;color:#374151;font-weight:600">${esc(sentTo)}</p>
    ${namesLine ? `<p style="margin:0 0 16px;font-size:13px;line-height:1.6;color:#374151">${esc(namesLine)}</p>` : ''}
    <p style="margin:0 0 16px;font-size:13px;color:#6b7280">Agents see the request without the client's name or contact details.</p>
    <p style="margin:18px 0 0"><a href="${esc(url)}" style="display:inline-block;background:#059669;color:#fff;text-decoration:none;font-weight:600;padding:11px 20px;border-radius:10px">Open custom requests</a></p>`;

  const text = [
    `New custom package request #${ref}`,
    '', 'Client', ...contact.map(([k, v]) => `${k}: ${v}`),
    '', 'What they want', ...(rows.length ? rows.map(([k, v]) => `${k}: ${v}`) : ['Left open for agents to suggest.']),
    '', `Sent to: ${sentTo}`, ...(namesLine ? [namesLine] : []),
    '', `Open custom requests: ${url}`,
  ].join('\n');

  return {
    subject: `[UmrahMarket] New custom request #${ref} from ${client.name || client.email || 'a client'}`,
    preheader: rows.slice(0, 3).map(([, v]) => v).join(' · ') || 'A client sent a custom package request',
    bodyHtml,
    text,
  };
}

const EMAIL_AGENT_NAMES = 40;

// PostgREST returns at most 1000 rows per call; an 'all agents' request can
// have hundreds of recipients, so read them page by page.
async function recipientsFor(requestIds, cols) {
  const out = [];
  for (let from = 0; ; from += 1000) {
    const { data, error } = await supabaseAdmin.from('custom_request_recipients')
      .select(cols).in('request_id', requestIds).order('id', { ascending: true }).range(from, from + 999);
    if (error) throw new CustomRequestAdminError('Could not load request recipients');
    out.push(...(data || []));
    if (!data || data.length < 1000) return out;
  }
}

// .in() with hundreds of ids makes a very long URL; ask in chunks.
async function profilesByIds(ids, cols) {
  const out = [];
  for (let i = 0; i < ids.length; i += 150) {
    const { data } = await supabaseAdmin.from('profiles').select(cols).in('id', ids.slice(i, i + 150));
    out.push(...(data || []));
  }
  return out;
}

/**
 * WhatsApp request messages sent to these agents since `since`, newest first.
 * whatsapp_messages has no request column, so each message is matched to the
 * agent's latest request created before it was sent (see attachWhatsApp).
 */
async function requestMessagesFor(agentIds, since) {
  const out = [];
  for (let i = 0; i < agentIds.length; i += 150) {
    for (let from = 0; ; from += 1000) {
      const { data, error } = await supabaseAdmin.from('whatsapp_messages')
        .select('recipient_profile_id, status, created_at, error_message')
        .in('template_name', CUSTOM_REQUEST_TEMPLATES)
        .in('recipient_profile_id', agentIds.slice(i, i + 150))
        .gte('created_at', since)
        .order('created_at', { ascending: false }).range(from, from + 999);
      if (error) { logger.warn('[custom-request-admin] whatsapp log lookup failed', { error: error.message }); return out; }
      out.push(...(data || []));
      if (!data || data.length < 1000) break;
    }
  }
  return out;
}

/**
 * WhatsApps telling these clients about an agent's reply, newest first, or
 * null if the log could not be read. Matched to an offer by isOfferMessage.
 */
async function replyMessagesFor(clientIds, since) {
  const out = [];
  for (let i = 0; i < clientIds.length; i += 150) {
    for (let from = 0; ; from += 1000) {
      const { data, error } = await supabaseAdmin.from('whatsapp_messages')
        .select('recipient_profile_id, template_name, variables, status, created_at, error_code, error_message')
        .in('template_name', CLIENT_OFFER_TEMPLATES)
        .in('recipient_profile_id', clientIds.slice(i, i + 150))
        .gte('created_at', since)
        .order('created_at', { ascending: false }).range(from, from + 999);
      if (error) { logger.warn('[custom-request-admin] client whatsapp lookup failed', { error: error.message }); return null; }
      out.push(...(data || []));
      if (!data || data.length < 1000) break;
    }
  }
  return out;
}

/** Map<recipientId, client_viewed_at>, or null if views are not recorded yet (SQL not run). */
async function clientViewsFor(recipientIds) {
  const out = new Map();
  for (let i = 0; i < recipientIds.length; i += 150) {
    const { data, error } = await supabaseAdmin.from('custom_request_recipients')
      .select('id, client_viewed_at').in('id', recipientIds.slice(i, i + 150));
    if (error) { logger.warn('[custom-request-admin] offer views lookup failed', { error: error.message }); return null; }
    for (const r of data || []) out.set(r.id, r.client_viewed_at || null);
  }
  return out;
}

/** Map<recipientId, { at, error }>, or null if email status is not stored yet (SQL not run). */
async function clientEmailsFor(recipientIds) {
  const out = new Map();
  for (let i = 0; i < recipientIds.length; i += 150) {
    const { data, error } = await supabaseAdmin.from('custom_request_recipients')
      .select('id, client_emailed_at, client_email_error').in('id', recipientIds.slice(i, i + 150));
    if (error) { logger.warn('[custom-request-admin] email status lookup failed', { error: error.message }); return null; }
    for (const r of data || []) out.set(r.id, { at: r.client_emailed_at || null, error: r.client_email_error || null });
  }
  return out;
}

// Did the client see this version of the offer?
//   viewed | earlier (only the version before the agent's last update) | not_viewed | unknown
function offerView(x, views) {
  const at = views?.get(x.id) || null;
  if (x.client_decision) return { state: 'viewed', at: at || x.decided_at || null };
  if (!views) return { state: 'unknown', at: null };
  if (!at) return { state: 'not_viewed', at: null };
  return { state: Date.parse(at) >= Date.parse(x.responded_at) ? 'viewed' : 'earlier', at };
}

// The WhatsApp sent to the client about this agent's reply, or why there is none.
function replyWhatsApp(x, { ref, clientId, phone, optedOut, agentName, messages }) {
  if (!clientId) return { status: 'none', reason: 'guest' };
  if (!messages) return { status: 'none', reason: 'unknown' };
  const declined = x.status === 'declined';
  const sent = messages.filter((m) => m.recipient_profile_id === clientId
    && isOfferMessage(m, { ref, agentName, declined }));
  if (sent.length) return { status: sent[0].status, sentAt: sent[0].created_at, error: sent[0].error_code ? friendlyTwilioError(sent[0].error_code, sent[0].error_message) : sent[0].error_message || null, count: sent.length };
  if (!phone) return { status: 'none', reason: 'no_phone' };
  if (optedOut) return { status: 'none', reason: 'opted_out' };
  return { status: 'none', reason: CLIENT_OFFER_TEMPLATES.some((k) => templateSid(k)) ? 'not_sent' : 'template' };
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
      { data: await recipientsFor([reqRow.id], 'agent_id') },
    ]);
    const agentIds = [...new Set((rcps || []).map((r) => r.agent_id).filter(Boolean))];
    const agentNames = (await profilesByIds(agentIds, 'id, company_name, first_name, last_name'))
      .map(agentLabel).sort((a, b) => a.localeCompare(b));

    const ref = refCode(reqRow.id);
    const who = clientContact(client, reqRow);
    const recipients = await superadminAlertEmails();
    const mail = buildEmail({
      ref, client: who, audience: reqRow.audience, agentCount: agentIds.length, agentNames,
      details: withClientCountry(reqRow.details, who.phone), createdAt: reqRow.created_at,
    });

    const results = await Promise.allSettled(recipients.map((to) => sendBrandedEmail({ to, ...mail })));
    const sent = results.filter((r) => r.status === 'fulfilled').length;
    results.forEach((r, i) => {
      if (r.status === 'rejected') logger.error('[custom-request-admin] email failed', { to: recipients[i], ref, error: r.reason?.message });
    });

    const summary = describeDetails(withClientCountry(reqRow.details, who.phone)).filter(([k]) => ['Client from', 'Travel month', 'Travellers', 'Budget'].includes(k)).map(([, v]) => v).join(', ');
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
  // Closes requests whose client has booked since, so the tabs and counts are right.
  await loadOpenRequests().catch((e) => logger.warn('[custom-request-admin] booking check failed', { error: e?.message }));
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

  const rcps = await recipientsFor(rows.map((r) => r.id),
    'id, request_id, agent_id, status, message, price, package_id, offer, client_decision, decided_at, responded_at, viewed_at, created_at');

  const agentIds = [...new Set(rcps.map((r) => r.agent_id).filter(Boolean))];
  const clientIds = [...new Set(rows.map((r) => r.client_id).filter(Boolean))];
  const peopleIds = [...new Set([...clientIds, ...agentIds])];
  const people = await profilesByIds(peopleIds, 'id, first_name, last_name, email, phone, company_name, agent_number, whatsapp_opt_in');

  // Which request each WhatsApp belongs to: the agent's newest request sent before it.
  const oldest = rows.reduce((m, r) => (r.created_at < m ? r.created_at : m), rows[0].created_at);
  const since = new Date(Date.parse(oldest) - 60_000).toISOString();
  const replied = rcps.filter((x) => x.status === 'responded' || x.status === 'declined');
  const packageIds = [...new Set(replied.map((x) => x.package_id).filter(Boolean))];
  const offerIds = replied.filter((x) => x.status === 'responded').map((x) => x.id);
  const [msgs, replyMsgs, views, emails, { data: packages }] = await Promise.all([
    requestMessagesFor(agentIds, since),
    replyMessagesFor(clientIds, since),
    clientViewsFor(offerIds),
    clientEmailsFor(offerIds),
    packageIds.length ? supabaseAdmin.from('packages').select('id, name').in('id', packageIds) : { data: [] },
  ]);
  const packageName = new Map((packages || []).map((p) => [p.id, p.name]));
  const reqCreated = new Map(rows.map((r) => [r.id, Date.parse(r.created_at) || 0]));
  const byAgent = new Map();
  for (const x of rcps) {
    if (!byAgent.has(x.agent_id)) byAgent.set(x.agent_id, []);
    byAgent.get(x.agent_id).push(x.request_id);
  }
  const waByRecipient = new Map(); // `${requestId}:${agentId}` → { sentAt, status, count }
  for (const m of msgs) {
    const t = Date.parse(m.created_at) || 0;
    const owner = (byAgent.get(m.recipient_profile_id) || [])
      .filter((rid) => reqCreated.get(rid) - 60_000 <= t)
      .sort((a, b) => reqCreated.get(b) - reqCreated.get(a))[0];
    if (!owner) continue;
    const k = `${owner}:${m.recipient_profile_id}`;
    const cur = waByRecipient.get(k);
    if (!cur) waByRecipient.set(k, { sentAt: m.created_at, status: m.status, error: m.error_message || null, count: 1 });
    else cur.count += 1;
  }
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
        detailRows: describeDetails(withClientCountry(r.details, clientContact(c, r).phone)),
        stats: {
          sentTo: mine.length,
          viewed: mine.filter((x) => x.status !== 'new' || x.viewed_at).length,
          responded: mine.filter((x) => x.status === 'responded').length,
          declined: mine.filter((x) => x.status === 'declined').length,
        },
        // Every agent the request went to, with how far each got.
        recipients: mine.map((x) => {
          const a = P.get(x.agent_id) || {};
          return {
            id: x.id,
            agentId: x.agent_id,
            agentName: agentLabel(a),
            agentNumber: a.agent_number ?? null,
            agentPhone: a.phone || null,
            agentEmail: a.email || null,
            whatsappOptedOut: a.whatsapp_opt_in === false,
            whatsapp: waByRecipient.get(`${r.id}:${x.agent_id}`) || null,
            status: x.status || 'new',
            clientDecision: x.client_decision || null,
            viewedAt: x.viewed_at || null,
            respondedAt: x.responded_at || null,
          };
        }).sort((a, b) => (RECIPIENT_ORDER[a.status] ?? 9) - (RECIPIENT_ORDER[b.status] ?? 9) || a.agentName.localeCompare(b.agentName)),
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
              packageName: packageName.get(x.package_id) || null,
              offer: x.offer || null,
              clientDecision: x.client_decision || null,
              decidedAt: x.decided_at || null,
              clientView: x.status === 'responded' ? offerView(x, views) : null,
              clientWhatsapp: replyWhatsApp(x, { ref: refCode(r.id), clientId: r.client_id, phone: c?.phone, optedOut: c?.whatsapp_opt_in === false, agentName: agentLabel(a), messages: replyMsgs }),
              // null = not recorded (no SQL yet, a guest, or not an offer).
              clientEmail: x.status === 'responded' && r.client_id && emails
                ? { ...emails.get(x.id), noEmail: !c?.email } : null,
              respondedAt: x.responded_at || null,
            };
          }),
      };
    }),
  };
}
