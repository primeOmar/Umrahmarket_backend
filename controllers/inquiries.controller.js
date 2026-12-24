import { resolveTemplateSid } from '../services/whatsappTemplateSids.js';
import { notifyNewCustomRequest, notifyOfferAccepted } from '../services/whatsappAutoNotify.service.js';
import { notifySuperadminsNewCustomRequest } from '../services/customRequestAdmin.service.js';
import jwt from 'jsonwebtoken';
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import config from '../config/security.config.js';
import { sendGuestWhatsAppOtp, checkGuestWhatsAppOtp, toE164 } from '../services/guestVerification.service.js';
import { sendWhatsAppTemplate } from '../services/whatsappService.js';
import { sendCustomRequestReplyEmail } from '../services/email.service.js';
import { maskContactDeep, maskContactText } from '../services/contactRedaction.service.js';
import { notify } from '../services/push.service.js';
import { inboxAgentReply, inboxNewRequest, inboxOfferDecision, inboxRequestSent, inboxRequestUpdated } from '../services/customRequestInbox.service.js';
import { notifyClientOfOffer } from '../services/customOfferNotify.service.js';
import { OfferError, dropPrivatePackage, isPrivatePackage, resolveOfferPackage } from '../services/customOfferPackage.service.js';
import { readStays } from '../services/customOfferStays.service.js';
import { isPackageExpired } from '../utils/packageExpiry.js';
import { deriveClientCountry, isCountryPricingAvailable, resolvePriceTiers } from '../services/pricing.service.js';
import { clientCountry, passportCountry, priceCountry, withClientCountry } from '../services/customRequestCountry.service.js';
import { addRecipients, closeBookedRequests, inChunks, loadOpenRequests } from '../services/customRequestLifecycle.service.js';

const notifyAgentsOfRequest = (agents, country) => notify(agents.map((a) => a.id), {
  kind: 'request',
  title: 'New custom package request',
  body: `A pilgrim${country ? ` (${country})` : ''} is asking agents for a custom Umrah package.`,
  route: '/agent/messages',
});

const GROUP_TYPES = ['family', 'friends', 'couple', 'solo', 'group', 'other'];
const ROUTES = ['makkah', 'makkah_madinah', 'makkah_madinah_jeddah'];
const CURRENCIES = ['USD', 'KES'];
const MAX_RECIPIENTS = 200;
const DAILY_LIMIT = 5;
// Repeated edits within this time do not send agents another notification.
const EDIT_NOTICE_GAP_MS = 30 * 60 * 1000;

// Guest verification tokens are short-lived and scoped to this one purpose —
// they only ever unlock POST /api/inquiries/guest, never general auth.
const GUEST_TOKEN_AUDIENCE = 'guest-inquiry';
const GUEST_TOKEN_TTL = '15m';
const GUEST_OTP_MAX_PER_PHONE_PER_DAY = 5;
const GUEST_OTP_MAX_PER_IP_PER_DAY = 15;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const FRONTEND_BASE_URL = (
  process.env.FRONTEND_URL ||
  process.env.APP_URL ||
  process.env.WEB_APP_URL ||
  'https://umrahmarket.net'
).replace(/\/$/, '');

const fail = (res, message, status = 400) => res.status(status).json({ success: false, message });
const serverError = (res, error, ctx) => {
  logger.error(`Custom request error: ${ctx}`, { error: error?.message });
  return res.status(500).json({ success: false, message: 'An internal server error occurred.' });
};

const int = (v, min, max) => {
  const n = parseInt(v, 10);
  return Number.isFinite(n) && n >= min && n <= max ? n : null;
};

// Clients sometimes paste phone numbers/emails into free text; requests are
// meant to be anonymous until the client chooses to engage, so mask them.
const maskContacts = (s) => maskContactText(s)
  .replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, '[hidden]')
  .replace(/(?:\+?\d[\s().-]*){9,}/g, '[hidden]');

const cleanText = (v, max) => maskContacts(String(v ?? '')
  .replace(/<[^>]*>/g, '')
  .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
  .trim()).slice(0, max);

function sanitizeDetails(raw = {}) {
  const d = {};
  const month = /^\d{4}-(0[1-9]|1[0-2])$/.test(raw.travel_month ?? '') ? raw.travel_month : null;
  if (month) {
    const now = new Date();
    const cur = now.getUTCFullYear() * 12 + now.getUTCMonth();
    const [y, m] = month.split('-').map(Number);
    const diff = y * 12 + (m - 1) - cur;
    if (diff >= 0 && diff <= 24) d.travel_month = month;
  }
  if (raw.flexible_dates === true) d.flexible_dates = true;

  const passport = passportCountry(raw.passport_country);
  if (passport) d.passport_country = passport;

  const adults = int(raw.adults, 0, 100);
  const children = int(raw.children, 0, 100);
  const infants = int(raw.infants, 0, 100);
  if (adults !== null) d.adults = adults;
  if (children) d.children = children;
  if (infants) d.infants = infants;
  if ((adults ?? 0) + (children ?? 0) + (infants ?? 0) > 150) return { error: 'Group is too large.' };

  if (GROUP_TYPES.includes(raw.group_type)) d.group_type = raw.group_type;
  if (ROUTES.includes(raw.route)) d.route = raw.route;
  const nights = int(raw.nights, 1, 60);
  if (nights) d.nights = nights;
  const mk = int(raw.makkah_stars, 1, 5);
  const md = int(raw.madinah_stars, 1, 5);
  if (mk) d.makkah_stars = mk;
  if (md) d.madinah_stars = md;
  const hotelPref = cleanText(raw.hotel_preference, 150);
  if (hotelPref) d.hotel_preference = hotelPref;

  const budget = Number(raw.budget);
  if (Number.isFinite(budget) && budget > 0 && budget < 1e9) {
    d.budget = Math.round(budget);
    d.budget_currency = CURRENCIES.includes(raw.budget_currency) ? raw.budget_currency : 'USD';
    d.budget_per_person = raw.budget_per_person !== false;
  }
  const notes = cleanText(raw.notes, 1500);
  if (notes) d.notes = notes;
  return { details: d };
}

// The package a client wants a quote for (it has no price for their passport,
// or they want it changed). Kept as { id, name, agent_id } in the details.
// `before` is the saved request: an app that does not send these two fields
// keeps what was there.
async function addQuoteDetails(raw, details, before = {}) {
  if (raw?.passport_country === undefined && before.passport_country) details.passport_country = before.passport_country;
  const id = raw?.about_package?.id;
  const old = before.about_package;
  if (raw?.about_package === undefined || (old && id === old.id)) {
    if (old) details.about_package = old;
    return null;
  }
  if (typeof id !== 'string' || !id) return null;
  const { data: p } = await supabase.from('packages')
    .select('id, name, created_by, status, available_from').eq('id', id).maybeSingle();
  if (p?.status !== 'Active' || isPackageExpired(p)) return 'That package is no longer available. Remove it from your request, or choose another one.';
  details.about_package = { id: p.id, name: p.name, agent_id: p.created_by };
  return null;
}
// The agent of that package always gets the request.
const askedAgents = (body, details) => [...(Array.isArray(body?.agent_ids) ? body.agent_ids : []), details.about_package?.agent_id].filter(Boolean);

const agentLabel = (p) => p?.company_name || [p?.first_name, p?.last_name].filter(Boolean).join(' ') || 'Agent';
// Key order and missing values do not count as a change.
const sameDetails = (a, b) => {
  const norm = (d) => JSON.stringify(Object.entries(d ?? {}).sort(([x], [y]) => (x < y ? -1 : 1)));
  return norm(a) === norm(b);
};
// updated_at only moves while a request is open when the client edits it. The
// 2 seconds allow for a database default that stamps both columns on insert.
const editedAt = (r) => (r.updated_at && Date.parse(r.updated_at) - Date.parse(r.created_at) > 2000 ? r.updated_at : null);
const refCode = (id) => id.slice(0, 6).toUpperCase();

const money = (v) => {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 && n < 1e9 ? Math.round(n * 100) / 100 : null;
};
const list = (v, maxItems, maxLen) => (Array.isArray(v) ? v : [])
  .map((x) => cleanText(x, maxLen)).filter(Boolean).slice(0, maxItems);

// The agent's editable version of the client's request.
function sanitizeOffer(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const o = {};
  if (ROUTES.includes(raw.route)) o.route = raw.route;
  const nights = int(raw.nights, 1, 60);
  if (nights) o.nights = nights;
  if (/^\d{4}-(0[1-9]|1[0-2])$/.test(raw.travel_month ?? '')) o.travel_month = raw.travel_month;
  for (const k of ['departure_date', 'return_date']) {
    if (/^\d{4}-\d{2}-\d{2}$/.test(raw[k] ?? '')) o[k] = raw[k];
  }
  readStays(raw, o, cleanText);
  for (const k of ['adult_price', 'child_price', 'infant_price']) {
    const p = money(raw[k]);
    if (p) o[k] = p;
    // A child or infant can travel free; blank means automatic.
    else if (k !== 'adult_price' && raw[k] != null && raw[k] !== '' && Number(raw[k]) === 0) o[k] = 0;
  }
  o.currency = 'USD';
  const inc = list(raw.inclusions, 40, 120);
  const exc = list(raw.exclusions, 40, 120);
  const high = list(raw.highlights, 30, 120);
  if (high.length) o.highlights = high;
  if (inc.length) o.inclusions = inc;
  if (exc.length) o.exclusions = exc;
  return o;
}

// ── Client ───────────────────────────────────────────────────────────────────

// GET /api/inquiries/agents — approved agents a client can address directly
export const listAgents = async (_req, res) => {
  try {
    const { data, error } = await supabase
      .from('profiles')
      .select('id, company_name, first_name, last_name, agent_number')
      .eq('role', 'agent').eq('approved', true)
      .order('company_name', { ascending: true })
      .limit(500);
    if (error) throw error;
    return res.json({
      success: true,
      agents: (data ?? []).map((a) => ({ id: a.id, name: agentLabel(a), agent_number: a.agent_number })),
    });
  } catch (e) { return serverError(res, e, 'listAgents'); }
};

async function findAgents(audience, rawIds) {
  let q = supabase.from('profiles').select('id').eq('role', 'agent').eq('approved', true);
  if (audience === 'selected') {
    const ids = [...new Set((Array.isArray(rawIds) ? rawIds : []).filter((i) => typeof i === 'string'))];
    if (ids.length === 0) return [];
    q = q.in('id', ids.slice(0, MAX_RECIPIENTS));
  }
  const { data, error } = await q.limit(MAX_RECIPIENTS);
  if (error) throw error;
  return data ?? [];
}

const activeRequestExists = (res, r) => res.status(409).json({
  success: false,
  code: 'ACTIVE_REQUEST',
  request_id: r.id,
  ref: refCode(r.id),
  message: `You already have an open request (#${refCode(r.id)}). Edit that request instead of sending a new one.`,
});

// One open request per client: answers 409 ACTIVE_REQUEST when there is one.
// POST /api/inquiries  { audience: 'all'|'selected', agent_ids?: [], details: {...} }
export const createRequest = async (req, res) => {
  const clientId = req.user.id;
  const audience = req.body?.audience === 'all' ? 'all' : req.body?.audience === 'selected' ? 'selected' : null;
  if (!audience) return fail(res, 'Choose who should receive this request.');

  const parsed = sanitizeDetails(req.body?.details);
  if (parsed.error) return fail(res, parsed.error);

  try {
    const [active] = await loadOpenRequests({ clientId });
    if (active) return activeRequestExists(res, active);

    const since = new Date(Date.now() - 86400000).toISOString();
    const { count } = await supabase.from('custom_package_requests')
      .select('id', { count: 'exact', head: true }).eq('client_id', clientId).gte('created_at', since);
    if ((count ?? 0) >= DAILY_LIMIT) return fail(res, 'You have reached the daily request limit. Please try again tomorrow.', 429);

    const quoteError = await addQuoteDetails(req.body?.details, parsed.details);
    if (quoteError) return fail(res, quoteError, 409);
    const agentIds = askedAgents(req.body, parsed.details);
    if (audience === 'selected' && !agentIds.length) return fail(res, 'Select at least one agent.');
    const agents = await findAgents(audience, agentIds);
    if (!agents.length) return fail(res, 'No eligible agents found for this request.', 404);

    const { data: reqRow, error } = await supabase.from('custom_package_requests')
      .insert([{ client_id: clientId, audience, details: parsed.details, status: 'open' }]).select('id, created_at').single();
    if (error) throw error;

    // Double click or two devices: every caller sees the same first request,
    // so only that one is kept.
    const { data: open, error: openErr } = await supabase.from('custom_package_requests')
      .select('id, created_at').eq('client_id', clientId).eq('status', 'open');
    if (openErr) logger.warn('Custom request: duplicate check failed', { error: openErr.message });
    const first = (open ?? []).sort((x, y) => Date.parse(x.created_at) - Date.parse(y.created_at) || (x.id < y.id ? -1 : 1))[0];
    if (first && first.id !== reqRow.id) {
      await supabase.from('custom_package_requests').delete().eq('id', reqRow.id);
      return activeRequestExists(res, first);
    }

    const { error: rcpErr } = await supabase.from('custom_request_recipients')
      .insert(agents.map((a) => ({ request_id: reqRow.id, agent_id: a.id, status: 'new' })));
    if (rcpErr) {
      await supabase.from('custom_package_requests').delete().eq('id', reqRow.id);
      throw rcpErr;
    }

    const told = withClientCountry(parsed.details, req.user.phone);
    notifyAgentsOfRequest(agents, told.client_country);
    void inboxNewRequest(agents.map((a) => a.id), reqRow.id, told);
    void notifyNewCustomRequest(agents.map((a) => a.id), told, reqRow.id);
    // Every request is emailed to the superadmins with the client's details (never throws).
    void notifySuperadminsNewCustomRequest(reqRow.id);
    await inboxRequestSent(clientId, reqRow.id, agents.length); // in the bell as soon as the page refreshes it
    return res.status(201).json({ success: true, request_id: reqRow.id, notified_agents: agents.length });
  } catch (e) { return serverError(res, e, 'createRequest'); }
};

// PUT /api/inquiries/:id  { details: {...}, audience?: 'all'|'selected', agent_ids?: [] }
// Edits the client's open request. Agents who already have it keep it; more
// agents can be added, or the request opened up to all agents.
export const updateRequest = async (req, res) => {
  const parsed = sanitizeDetails(req.body?.details);
  if (parsed.error) return fail(res, parsed.error);
  try {
    const { data: found, error: findErr } = await supabase.from('custom_package_requests')
      .select('id, client_id, audience, details, status, created_at, updated_at')
      .eq('id', req.params.id).eq('client_id', req.user.id).maybeSingle();
    if (findErr) throw findErr;
    if (!found) return fail(res, 'Request not found.', 404);
    const [reqRow] = found.status === 'open' ? await closeBookedRequests([found]) : [];
    if (!reqRow) return fail(res, 'This request is no longer open, so it cannot be edited.', 409);

    const quoteError = await addQuoteDetails(req.body?.details, parsed.details, reqRow.details ?? {});
    if (quoteError) return fail(res, quoteError, 409);
    const audience = reqRow.audience === 'all' || req.body?.audience === 'all' ? 'all' : 'selected';
    const widened = audience !== reqRow.audience;
    const { data: rcps, error: rcpErr } = await supabase.from('custom_request_recipients')
      .select('id, agent_id, status, client_decision').eq('request_id', reqRow.id);
    if (rcpErr) throw rcpErr;
    const have = new Set((rcps ?? []).map((r) => r.agent_id));
    const added = (widened || audience === 'selected' ? await findAgents(audience, askedAgents(req.body, parsed.details)) : [])
      .filter((a) => !have.has(a.id));

    const changed = !sameDetails(parsed.details, reqRow.details);
    if (!changed && !widened && !added.length) return res.json({ success: true, changed: false, notified_agents: 0 });

    if (changed || widened) {
      const { data: saved, error } = await supabase.from('custom_package_requests')
        .update({ details: parsed.details, audience, ...(changed && { updated_at: new Date().toISOString() }) })
        .eq('id', reqRow.id).eq('status', 'open').select('id');
      if (error) throw error;
      if (!saved?.length) return fail(res, 'This request is no longer open, so it cannot be edited.', 409);
    }
    await addRecipients(added.map((a) => ({ request_id: reqRow.id, agent_id: a.id, status: 'new' })));

    if (changed) {
      // The request is different now: agents who looked, passed or had their
      // offer declined get it as new. Offers still waiting stay as they are.
      const again = (rcps ?? []).filter((r) => ['viewed', 'declined'].includes(r.status) || r.client_decision === 'declined').map((r) => r.id);
      await inChunks(again, async (ids) => {
        const { error } = await supabase.from('custom_request_recipients')
          .update({ status: 'new', client_decision: null, decided_at: null }).in('id', ids);
        if (error) logger.error('Custom request edit: could not mark as new', { error: error.message });
        return [];
      });
      const last = editedAt(reqRow);
      if (have.size && (!last || Date.now() - Date.parse(last) > EDIT_NOTICE_GAP_MS)) {
        void inboxRequestUpdated([...have], reqRow.id);
        notify([...have], {
          kind: 'request',
          title: 'Custom package request updated',
          body: 'A pilgrim changed their custom Umrah package request.',
          route: '/agent/messages',
        });
      }
    }
    if (added.length) {
      const told = withClientCountry(parsed.details, req.user.phone);
      notifyAgentsOfRequest(added, told.client_country);
      void inboxNewRequest(added.map((a) => a.id), reqRow.id, told);
      void notifyNewCustomRequest(added.map((a) => a.id), told, reqRow.id);
    }
    return res.json({ success: true, changed: true, notified_agents: added.length });
  } catch (e) { return serverError(res, e, 'updateRequest'); }
};

// The client's page shows every offer in full, so loading it counts as viewing
// them. Superadmins see this time. Never fails the page (e.g. before
// sql/2026-12-24_custom_offer_client_viewed.sql has been run).
async function markOffersViewed(ids, at) {
  try {
    await inChunks(ids, async (chunk) => {
      const { error } = await supabase.from('custom_request_recipients').update({ client_viewed_at: at }).in('id', chunk);
      if (error) throw error;
      return [];
    });
  } catch (e) { logger.warn('Custom requests: could not record offer views', { error: e?.message }); }
}

// What the offer card needs from the package, and whether checkout would take it.
function offerPackage(x, packages, loaded, agentApproved, countries) {
  if (!x.package_id) return { bookable: false, package: null };
  const p = packages.get(x.package_id);
  const first = Array.isArray(p?.image_urls) ? p.image_urls[0] : null;
  return {
    bookable: !loaded || (!!p && agentApproved && (p.status === 'Active' || isPrivatePackage(p)) && !isPackageExpired(p)
      && countries.every((c) => isCountryPricingAvailable(p, c))),
    package: p ? {
      image: (typeof first === 'string' ? first : first?.secure_url || first?.url) || null,
      highlights: Array.isArray(p.highlights) ? maskContactDeep(p.highlights.filter((h) => typeof h === 'string').slice(0, 6)) : [],
    } : null,
  };
}

// GET /api/inquiries/mine — client's requests + agent proposals
export const listMyRequests = async (req, res) => {
  const openedAt = new Date().toISOString();
  try {
    await loadOpenRequests({ clientId: req.user.id }); // closes it if the client has booked since
    const { data: reqs, error } = await supabase.from('custom_package_requests')
      .select('id, audience, details, status, created_at, updated_at')
      .eq('client_id', req.user.id).order('created_at', { ascending: false }).limit(50);
    if (error) throw error;
    if (!reqs?.length) return res.json({ success: true, requests: [] });

    const { data: rcps, error: rErr } = await supabase.from('custom_request_recipients')
      .select('id, request_id, agent_id, status, message, price, package_id, offer, client_decision, responded_at, viewed_at')
      .in('request_id', reqs.map((r) => r.id));
    if (rErr) throw rErr;

    const responded = (rcps ?? []).filter((r) => r.status === 'responded');
    const agentIds = [...new Set(responded.map((r) => r.agent_id))];
    const { data: profs } = agentIds.length
      ? await supabase.from('profiles').select('id, company_name, first_name, last_name, approved').in('id', agentIds)
      : { data: [] };
    const profMap = new Map((profs ?? []).map((p) => [p.id, p]));

    const packageIds = [...new Set(responded.map((r) => r.package_id).filter(Boolean))];
    const { data: linked, error: pkgErr } = packageIds.length
      ? await supabase.from('packages').select('id, price, price_tiers, country_pricing, status, available_from, image_urls, highlights').in('id', packageIds)
      : { data: [] };
    if (pkgErr) logger.warn('Custom requests: offer packages not loaded', { error: pkgErr.message });
    const packages = new Map((linked ?? []).map((p) => [p.id, p]));
    // A linked package is booked at its current price for the client's country, so show that one.
    const payCountry = deriveClientCountry(req.user.phone);
    const linkedPrices = new Map((linked ?? []).filter((p) => !isPrivatePackage(p)).map((p) => [p.id, resolvePriceTiers(p, payCountry)]));
    for (const r of responded) {
      const t = r.offer?.private_package ? null : linkedPrices.get(r.package_id);
      if (!(t?.adult > 0)) continue;
      r.price = t.adult;
      r.offer = { ...(r.offer ?? {}), adult_price: t.adult, child_price: t.child, infant_price: t.infant };
    }

    void markOffersViewed(responded.filter((r) => !r.client_decision).map((r) => r.id), openedAt);
    return res.json({
      success: true,
      requests: reqs.map((r) => {
        const mine = (rcps ?? []).filter((x) => x.request_id === r.id);
        return {
          ...r,
          ref: refCode(r.id),
          edited_at: r.status === 'open' ? editedAt(r) : null,
          recipient_ids: r.audience === 'selected' ? mine.map((x) => x.agent_id) : [],
          sent_to: mine.length,
          viewed_by: mine.filter((x) => x.status !== 'new' || x.viewed_at).length,
          responses: mine.filter((x) => x.status === 'responded').map((x) => ({
            id: x.id,
            agent_name: maskContactText(agentLabel(profMap.get(x.agent_id))),
            agent_approved: profMap.get(x.agent_id)?.approved === true,
            ...offerPackage(x, packages, !pkgErr, profMap.get(x.agent_id)?.approved === true, [payCountry, priceCountry(r.details, req.user.phone)]),
            message: maskContactText(x.message), price: x.price, package_id: x.package_id, responded_at: x.responded_at,
            offer: maskContactDeep(x.offer ?? null), client_decision: x.client_decision ?? null,
          })),
        };
      }),
    });
  } catch (e) { return serverError(res, e, 'listMyRequests'); }
};

// POST /api/inquiries/:id/offers/:recipientId/decision { decision: 'accept'|'decline' }
export const decideOffer = async (req, res) => {
  const accept = req.body?.decision === 'accept';
  if (!accept && req.body?.decision !== 'decline') return fail(res, 'Invalid decision.');
  try {
    const { data: reqRow } = await supabase.from('custom_package_requests')
      .select('id, status, updated_at').eq('id', req.params.id).eq('client_id', req.user.id).maybeSingle();
    if (!reqRow) return fail(res, 'Request not found.', 404);
    if (reqRow.status !== 'open') return fail(res, 'This request is no longer open.', 409);

    const { data: rcp } = await supabase.from('custom_request_recipients')
      .select('id, agent_id, status, client_decision').eq('id', req.params.recipientId).eq('request_id', reqRow.id).maybeSingle();
    if (!rcp || rcp.status !== 'responded') return fail(res, 'Offer not found.', 404);
    if (rcp.client_decision) return fail(res, 'You have already responded to this offer.', 409);

    const now = new Date().toISOString();
    if (accept) {
      // Taking the request first means two offers can never both be accepted.
      const { data: won, error: wonErr } = await supabase.from('custom_package_requests')
        .update({ status: 'accepted', updated_at: now }).eq('id', reqRow.id).eq('status', 'open').select('id');
      if (wonErr) throw wonErr;
      if (!won?.length) return fail(res, 'This request is no longer open.', 409);
    }
    const { error } = await supabase.from('custom_request_recipients')
      .update({ client_decision: accept ? 'accepted' : 'declined', decided_at: now }).eq('id', rcp.id);
    if (error) {
      if (accept) await supabase.from('custom_package_requests').update({ status: 'open', updated_at: reqRow.updated_at }).eq('id', reqRow.id);
      throw error;
    }
    if (accept) void notifyOfferAccepted(rcp.id);
    void inboxOfferDecision(rcp.agent_id, reqRow.id, accept);
    notify([rcp.agent_id], {
      kind: 'offer',
      title: accept ? 'Your offer was accepted' : 'Your offer was declined',
      body: accept ? 'The pilgrim accepted your custom package offer.' : 'The pilgrim declined your custom package offer.',
      route: `/agent/requests/${rcp.id}`,
    });
    return res.json({ success: true });
  } catch (e) { return serverError(res, e, 'decideOffer'); }
};

// POST /api/inquiries/:id/close — kept for older app versions. A request now
// ends only when the client accepts an offer or books a package.
export const closeRequest = (_req, res) =>
  fail(res, 'A request stays open until you accept an offer or book a package. You can edit it on the website at any time.', 409);

// ── Agent ────────────────────────────────────────────────────────────────────

const RECIPIENT_COLS = 'id, request_id, status, message, price, package_id, offer, client_decision, responded_at, created_at';

/**
 * What this agent sees: every open request sent to them, plus the ones where
 * their own offer was accepted. An "all agents" request also reaches agents
 * who were approved after it was sent (or were past MAX_RECIPIENTS).
 */
async function agentInbox(agent) {
  const open = await loadOpenRequests();
  const mineIn = (ids) => inChunks(ids, async (chunk) => {
    const { data, error } = await supabase.from('custom_request_recipients')
      .select(RECIPIENT_COLS).eq('agent_id', agent.id).in('request_id', chunk);
    if (error) throw error;
    return data ?? [];
  });
  let rcps = await mineIn(open.map((r) => r.id));

  if (agent.approved === true) {
    const have = new Set(rcps.map((r) => r.request_id));
    const missing = open.filter((r) => r.audience === 'all' && !have.has(r.id)).map((r) => r.id);
    if (missing.length) {
      try {
        await addRecipients(missing.map((id) => ({ request_id: id, agent_id: agent.id, status: 'new' })));
        rcps = rcps.concat(await mineIn(missing));
      } catch (e) {
        logger.error('Custom requests: could not add agent to open requests', { agentId: agent.id, error: e?.message });
      }
    }
  }

  const { data: won, error } = await supabase.from('custom_request_recipients')
    .select(RECIPIENT_COLS).eq('agent_id', agent.id).eq('client_decision', 'accepted')
    .order('created_at', { ascending: false }).limit(50);
  if (error) throw error;
  const wonIds = (won ?? []).map((r) => r.request_id);
  const { data: wonReqs, error: wonErr } = wonIds.length
    ? await supabase.from('custom_package_requests')
      .select('id, client_id, guest_whatsapp, audience, details, status, created_at, updated_at').in('id', wonIds).eq('status', 'accepted')
    : { data: [] };
  if (wonErr) throw wonErr;

  const requests = new Map([...open, ...(wonReqs ?? [])].map((r) => [r.id, r]));
  const rows = new Map(); // one row per request
  for (const r of [...rcps, ...(won ?? [])]) {
    if (requests.has(r.request_id) && !rows.has(r.request_id)) rows.set(r.request_id, { rcp: r, request: requests.get(r.request_id) });
  }
  return [...rows.values()].sort((x, y) => Date.parse(y.request.created_at) - Date.parse(x.request.created_at));
}

const unreadIn = (inbox) => inbox.filter(({ rcp, request }) => rcp.status === 'new' && request.status === 'open').length;

/** Map<client id, phone>. Only ever used to work out the country. */
async function phonesOf(requests) {
  const ids = [...new Set(requests.map((q) => q.client_id).filter(Boolean))];
  const rows = await inChunks(ids, async (chunk) => {
    const { data, error } = await supabase.from('profiles').select('id, phone').in('id', chunk);
    if (error) logger.warn('Custom requests: client countries not loaded', { error: error.message });
    return data ?? [];
  });
  return new Map(rows.map((p) => [p.id, p.phone]));
}

// Another agent's package is not shown: that is between the client and its agent.
const detailsFor = (agentId, { about_package: about, ...d } = {}) => (about?.agent_id === agentId ? { ...d, about_package: { id: about.id, name: about.name } } : d);

// GET /api/inquiries/agent/incoming — anonymised: the client's country, but no identity
export const listIncoming = async (req, res) => {
  try {
    const inbox = await agentInbox(req.user);
    const phones = await phonesOf(inbox.map((x) => x.request));
    const phoneOf = (q) => phones.get(q.client_id) ?? q.guest_whatsapp;
    return res.json({
      success: true,
      approved: req.user.approved === true,
      unread: unreadIn(inbox),
      requests: inbox.map(({ rcp: r, request: q }) => ({
        recipient_id: r.id, ref: refCode(r.request_id), audience: q.audience, details: detailsFor(req.user.id, q.details ?? {}),
        client_country: clientCountry(q.details, phoneOf(q)), price_country: priceCountry(q.details, phoneOf(q)),
        request_status: q.status, my_status: r.status, my_message: r.message, my_price: r.price,
        // A private package is not in the agent's list: show the one it was made from.
        my_package_id: r.offer?.private_package ? (r.offer.source_package_id ?? null) : r.package_id, my_offer: r.offer ?? null, client_decision: r.client_decision ?? null,
        received_at: r.created_at, responded_at: r.responded_at,
        edited_at: q.status === 'open' ? editedAt(q) : null,
      })),
    });
  } catch (e) { return serverError(res, e, 'listIncoming'); }
};

// GET /api/inquiries/agent/unread-count — polled by the dashboard badge; counts
// exactly what the list shows as new.
export const unreadCount = async (req, res) => {
  try {
    return res.json({ success: true, unread: unreadIn(await agentInbox(req.user)) });
  } catch (e) { return serverError(res, e, 'unreadCount'); }
};

// POST /api/inquiries/agent/:recipientId/view
export const markViewed = async (req, res) => {
  try {
    await supabase.from('custom_request_recipients')
      .update({ status: 'viewed', viewed_at: new Date().toISOString() })
      .eq('id', req.params.recipientId).eq('agent_id', req.user.id).eq('status', 'new');
    return res.json({ success: true });
  } catch (e) { return serverError(res, e, 'markViewed'); }
};

// POST /api/inquiries/agent/:recipientId/respond
//   { decline?, message, offer?, price?, package_id?, make_public? }
// package_id alone: the client pays that package's price. With a lower
// offer.adult_price: only this client gets that price (see customOfferPackage).
// make_public: also list a custom package for everyone.
export const respond = async (req, res) => {
  const agentId = req.user.id;
  const decline = req.body?.decline === true;
  const message = cleanText(req.body?.message, 1500);
  const price = Number(req.body?.price);
  const offer = decline ? null : sanitizeOffer(req.body?.offer);
  const offerHasContent = !!offer && Object.keys(offer).some((k) => k !== 'currency');
  const packageId = !decline && typeof req.body?.package_id === 'string' && req.body.package_id ? req.body.package_id : null;
  const makePublic = !decline && !packageId && req.body?.make_public === true;
  if (!decline && !message && !offerHasContent && !packageId) return fail(res, 'Add offer details or a short message.');
  if (!decline && req.body?.price != null && req.body.price !== '' && !(price > 0 && price < 1e9)) return fail(res, 'Invalid price.');

  try {
    const { data: rcp, error } = await supabase.from('custom_request_recipients')
      .select('id, request_id, status, client_decision').eq('id', req.params.recipientId).eq('agent_id', agentId).maybeSingle();
    if (error) throw error;
    if (!rcp) return fail(res, 'Request not found.', 404);
    if (rcp.client_decision) return fail(res, 'The client has already responded to this offer.', 409);

    const { data: reqRow } = await supabase.from('custom_package_requests')
      .select('id, status, client_id, details, created_at, guest_whatsapp, guest_email').eq('id', rcp.request_id).maybeSingle();
    if (reqRow?.status !== 'open' || !(await closeBookedRequests([reqRow])).length) {
      return fail(res, 'This request is no longer open. The pilgrim accepted an offer or booked a package.', 409);
    }

    let phone = reqRow.guest_whatsapp;
    if (reqRow.client_id && !decline) {
      const { data: client, error: clientErr } = await supabase.from('profiles').select('phone').eq('id', reqRow.client_id).maybeSingle();
      if (clientErr) throw clientErr; // the price depends on it
      phone = client?.phone;
    }
    const resolved = decline ? { offer: null, package_id: null, linked_id: null } : await resolveOfferPackage({
      rcpId: rcp.id, ref: refCode(rcp.request_id), agent: req.user, hasClient: !!reqRow.client_id,
      offer: offerHasContent ? offer : null, price: price > 0 ? price : null, packageId, makePublic,
      country: priceCountry(reqRow.details, phone), payCountry: deriveClientCountry(phone),
    });
    if (decline) await dropPrivatePackage(rcp.id);
    const headline = resolved.offer?.adult_price ?? null;

    const { error: upErr } = await supabase.from('custom_request_recipients').update({
      status: decline ? 'declined' : 'responded',
      message: decline ? null : (message || null),
      price: headline,
      offer: resolved.offer,
      package_id: resolved.package_id,
      responded_at: new Date().toISOString(),
    }).eq('id', rcp.id);
    if (upErr) {
      if (resolved.created_id) await supabase.from('packages').delete().eq('id', resolved.created_id);
      throw upErr;
    }

    const { data: agent } = await supabase.from('profiles')
      .select('company_name, first_name, last_name').eq('id', agentId).maybeSingle();
    const agentName = agentLabel(agent);

    // Guests have no dashboard — push the reply out via WhatsApp + email.
    // Signed-in clients get a WhatsApp prompt to log in and review the offer.
    // Non-critical: failures here never fail the agent's request.
    if (!reqRow.client_id && (reqRow.guest_whatsapp || reqRow.guest_email)) {
      notifyGuestOfReply({
        ref: refCode(rcp.request_id),
        whatsapp: reqRow.guest_whatsapp,
        email: reqRow.guest_email,
        agentName,
        decline,
        message,
        price: headline,
      }).catch((e) => logger.error('Guest reply notification failed', { error: e?.message, requestId: rcp.request_id }));
    }
    if (reqRow.client_id && !decline) {
      notify([reqRow.client_id], {
        kind: 'offer',
        title: 'New offer for your custom package',
        body: `${maskContactText(agentName) || 'An agent'} sent you an offer.`,
        route: '/custom-requests',
      });
    }
    if (reqRow.client_id) {
      void notifyClientOfOffer(rcp.id); // WhatsApp + email; never throws
      void inboxAgentReply(reqRow.client_id, reqRow.id, { agentName, decline, updated: rcp.status === 'responded', price: headline, recipientId: rcp.id });
    }

    return res.json({
      success: true,
      package_id: resolved.linked_id,
      bookable: !!resolved.package_id,
      made_public: !!resolved.created_id,
    });
  } catch (e) {
    if (e instanceof OfferError) return fail(res, e.message, e.status);
    return serverError(res, e, 'respond');
  }
};

// Pushes an agent's reply to a guest requester, who has no dashboard to
// check. WhatsApp requires an approved Content Template (business-initiated
// message, outside Twilio Verify's OTP-only scope) — configure its SID in
// TWILIO_TEMPLATE_CUSTOM_REQUEST_REPLY_SID. Email always attempts to send
// regardless of WhatsApp template availability.
async function notifyGuestOfReply({ ref, whatsapp, email, agentName, decline, message, price }) {
  const templateSid = resolveTemplateSid('TWILIO_TEMPLATE_CUSTOM_REQUEST_REPLY_SID');
  if (whatsapp && templateSid) {
    const summary = decline
      ? `${agentName} isn't able to take on your request this time. Other agents may still respond.`
      : `${agentName} sent an offer${price ? ` of $${price.toLocaleString('en-US')}` : ''}: ${(message || '').slice(0, 300)}`;
    await sendWhatsAppTemplate({
      to: whatsapp, templateSid, templateName: 'custom_request_reply',
      variables: { 1: ref, 2: summary }, category: 'other', meta: { recipientType: 'guest' },
    });
  } else if (whatsapp && !templateSid) {
    logger.warn('Custom request reply: TWILIO_TEMPLATE_CUSTOM_REQUEST_REPLY_SID not set — WhatsApp notification skipped, email only.');
  }

  if (email) {
    await sendCustomRequestReplyEmail({ to: email, ref, agentName, decline, message, price });
  }
}

// ── Guest (unauthenticated) ──────────────────────────────────────────────────
// Guests may request a custom package without an account, but must verify a
// WhatsApp number (Twilio Verify OTP) and supply an email first. Agent
// replies are pushed out to both — there is no dashboard to check.

// POST /api/inquiries/guest/otp/send { whatsapp }
export const sendGuestOtp = async (req, res) => {
  const e164 = toE164(req.body?.whatsapp);
  if (!e164) return fail(res, 'Enter a valid WhatsApp number, including country code.');

  try {
    const since = new Date(Date.now() - 86400000).toISOString();
    const ip = String(req.ip || '').slice(0, 64);
    const { count: phoneCount } = await supabase.from('guest_otp_throttle')
      .select('id', { count: 'exact', head: true }).eq('phone', e164).gte('created_at', since);
    if ((phoneCount ?? 0) >= GUEST_OTP_MAX_PER_PHONE_PER_DAY) {
      return fail(res, 'Too many verification attempts for this number today. Please try again tomorrow.', 429);
    }
    if (ip) {
      const { count: ipCount } = await supabase.from('guest_otp_throttle')
        .select('id', { count: 'exact', head: true }).eq('ip', ip).gte('created_at', since);
      if ((ipCount ?? 0) >= GUEST_OTP_MAX_PER_IP_PER_DAY) {
        return fail(res, 'Too many verification attempts from this device today. Please try again tomorrow.', 429);
      }
    }

    const sent = await sendGuestWhatsAppOtp(e164);
    await supabase.from('guest_otp_throttle').insert([{ phone: e164, ip: ip || null }]);
    if (!sent.ok) return fail(res, sent.error || 'Could not send the verification code.', 502);

    return res.json({ success: true, message: 'A verification code was sent to your WhatsApp number.' });
  } catch (e) { return serverError(res, e, 'sendGuestOtp'); }
};

// POST /api/inquiries/guest/otp/verify { whatsapp, code } → short-lived token
export const verifyGuestOtp = async (req, res) => {
  const e164 = toE164(req.body?.whatsapp);
  const code = String(req.body?.code ?? '').trim();
  if (!e164) return fail(res, 'Enter a valid WhatsApp number, including country code.');
  if (!/^\d{4,10}$/.test(code)) return fail(res, 'Enter the verification code you received.');

  try {
    const checked = await checkGuestWhatsAppOtp(e164, code);
    if (!checked.ok) return fail(res, checked.error || 'Verification is temporarily unavailable.', 502);
    if (!checked.approved) return fail(res, 'That code is incorrect or has expired. Request a new one.');

    const token = jwt.sign(
      { purpose: 'guest_inquiry', whatsapp: e164 },
      config.jwt.accessTokenSecret,
      { expiresIn: GUEST_TOKEN_TTL, issuer: config.jwt.issuer, audience: GUEST_TOKEN_AUDIENCE },
    );
    return res.json({ success: true, token, expires_in: GUEST_TOKEN_TTL });
  } catch (e) { return serverError(res, e, 'verifyGuestOtp'); }
};

// POST /api/inquiries/guest { token, email, audience, agent_ids?, details }
export const createGuestRequest = async (req, res) => {
  let decoded;
  try {
    decoded = jwt.verify(req.body?.token, config.jwt.accessTokenSecret, {
      audience: GUEST_TOKEN_AUDIENCE, issuer: config.jwt.issuer,
    });
    if (decoded?.purpose !== 'guest_inquiry' || !decoded?.whatsapp) throw new Error('bad token');
  } catch {
    // 409, not 401 — this is an unauthenticated public endpoint, and a 401
    // here would otherwise trip the frontend's session-expiry/auth-refresh
    // interceptor meant for logged-in users.
    return fail(res, 'Your WhatsApp verification has expired. Please verify your number again.', 409);
  }
  const whatsapp = decoded.whatsapp;

  const email = String(req.body?.email ?? '').trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 160) return fail(res, 'Enter a valid email address.');

  const audience = req.body?.audience === 'all' ? 'all' : req.body?.audience === 'selected' ? 'selected' : null;
  if (!audience) return fail(res, 'Choose who should receive this request.');

  const parsed = sanitizeDetails(req.body?.details);
  if (parsed.error) return fail(res, parsed.error);

  try {
    const since = new Date(Date.now() - 86400000).toISOString();
    const { count } = await supabase.from('custom_package_requests')
      .select('id', { count: 'exact', head: true }).eq('guest_whatsapp', whatsapp).gte('created_at', since);
    if ((count ?? 0) >= DAILY_LIMIT) return fail(res, 'You have reached the daily request limit. Please try again tomorrow.', 429);

    let q = supabase.from('profiles').select('id').eq('role', 'agent').eq('approved', true);
    if (audience === 'selected') {
      const ids = [...new Set((Array.isArray(req.body?.agent_ids) ? req.body.agent_ids : []).filter((i) => typeof i === 'string'))];
      if (ids.length === 0) return fail(res, 'Select at least one agent.');
      q = q.in('id', ids.slice(0, MAX_RECIPIENTS));
    }
    const { data: agents, error: agErr } = await q.limit(MAX_RECIPIENTS);
    if (agErr) throw agErr;
    if (!agents?.length) return fail(res, 'No eligible agents found for this request.', 404);

    const { data: reqRow, error } = await supabase.from('custom_package_requests')
      .insert([{
        client_id: null, audience, details: parsed.details,
        guest_whatsapp: whatsapp, guest_email: email, guest_verified_at: new Date().toISOString(),
      }]).select('id, created_at').single();
    if (error) throw error;

    const { error: rcpErr } = await supabase.from('custom_request_recipients')
      .insert(agents.map((a) => ({ request_id: reqRow.id, agent_id: a.id })));
    if (rcpErr) {
      await supabase.from('custom_package_requests').delete().eq('id', reqRow.id);
      throw rcpErr;
    }

    const told = withClientCountry(parsed.details, whatsapp);
    notifyAgentsOfRequest(agents, told.client_country);
    void inboxNewRequest(agents.map((a) => a.id), reqRow.id, told);
    void notifyNewCustomRequest(agents.map((a) => a.id), told, reqRow.id);
    // Every request is emailed to the superadmins with the client's details (never throws).
    void notifySuperadminsNewCustomRequest(reqRow.id);
    return res.status(201).json({
      success: true, request_id: reqRow.id, ref: refCode(reqRow.id), notified_agents: agents.length,
    });
  } catch (e) { return serverError(res, e, 'createGuestRequest'); }
};
