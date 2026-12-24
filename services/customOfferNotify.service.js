// Tells a client about an agent's reply to their custom request: WhatsApp and
// email, both automatic whenever an offer is sent or updated. The two are
// independent, so the client still hears by email when WhatsApp fails.
// Superadmins can send them again from Custom Requests.
import { supabaseAdmin as supabase } from '../config/supabase.js';
import logger from '../config/logger.js';
import { sendBrandedEmail, escapeEmailHtml as esc } from './email.service.js';
import { maskContactText } from './contactRedaction.service.js';
import { resolvePriceTiers } from './pricing.service.js';
import { cleanVar, notifyProfile, templateSid } from './whatsappNotify.js';

// Newest first: client_custom_offer has a button that opens the request;
// custom_request_reply is the older text-only message.
export const CLIENT_OFFER_TEMPLATES = ['client_custom_offer', 'custom_request_reply'];

const SITE = () => (process.env.FRONTEND_URL || process.env.APP_URL || 'https://www.umrahmarket.net').replace(/\/+$/, '');
const ROUTES = { makkah: 'Makkah only', makkah_madinah: 'Makkah & Madinah', makkah_madinah_jeddah: 'Makkah, Madinah & Jeddah' };
const usd = (n) => `$${Number(n).toLocaleString('en-US', { maximumFractionDigits: 2 })}`;
const refOf = (id) => String(id).slice(0, 6).toUpperCase();
const agentLabel = (p) => p?.company_name || [p?.first_name, p?.last_name].filter(Boolean).join(' ') || 'Agent';
const requestPath = (requestId) => `client/dashboard?tab=custom&request=${encodeURIComponent(requestId)}`;

/** Does this logged WhatsApp tell the client about this agent's reply to this request? */
export function isOfferMessage(m, { ref, agentName, declined }) {
  const v = m.variables || {};
  const agent = cleanVar(agentName);
  if (m.template_name === 'client_custom_offer') return !declined && v[2] === ref && v[3] === agent;
  return v[1] === ref && String(v[2] || '').startsWith(`${agent} ${declined ? 'declined this request' : 'sent an offer'}`);
}

async function load(recipientId) {
  const { data: rcp, error } = await supabase.from('custom_request_recipients')
    .select('id, request_id, agent_id, status, message, price, package_id, offer').eq('id', recipientId).maybeSingle();
  if (error) throw error;
  if (!rcp) return null;
  const { data: reqRow } = await supabase.from('custom_package_requests').select('id, client_id, details').eq('id', rcp.request_id).maybeSingle();
  if (!reqRow?.client_id) return null;
  const [{ data: client }, { data: agent }, { data: pkg }] = await Promise.all([
    supabase.from('profiles').select('id, first_name, email, phone, whatsapp_opt_in').eq('id', reqRow.client_id).maybeSingle(),
    supabase.from('profiles').select('company_name, first_name, last_name').eq('id', rcp.agent_id).maybeSingle(),
    // A linked package is booked at its current price.
    rcp.package_id && !rcp.offer?.private_package
      ? supabase.from('packages').select('id, price, price_tiers').eq('id', rcp.package_id).maybeSingle() : { data: null },
  ]);
  const o = { ...(rcp.offer || {}) };
  if (o.adult_price == null && rcp.price != null) o.adult_price = rcp.price;
  const t = pkg ? resolvePriceTiers(pkg) : null;
  if (t?.adult > 0) Object.assign(o, { adult_price: t.adult, child_price: t.child, infant_price: t.infant });
  return { rcp, reqRow, client, agentName: agentLabel(agent), offer: o };
}

async function sendWhatsApp({ rcp, reqRow, client, agentName, offer }) {
  if (!client?.phone) return { ok: false, reason: 'no_phone' };
  if (client.whatsapp_opt_in === false) return { ok: false, reason: 'opted_out' };
  const reference = refOf(reqRow.id);
  const declined = rcp.status === 'declined';
  let r;
  if (!declined && templateSid('client_custom_offer')) {
    r = await notifyProfile('client_custom_offer', client.id, {
      name: client.first_name || 'there', reference, agent: agentName,
      offer: [offer.package_name, offer.adult_price ? `${usd(offer.adult_price)} per adult` : null].filter(Boolean).join(', ') || 'see the details in your dashboard',
      request_path: requestPath(reqRow.id),
    });
  } else if (templateSid('custom_request_reply')) {
    const url = `${SITE()}/${requestPath(reqRow.id)}`;
    r = await notifyProfile('custom_request_reply', client.id, {
      reference,
      summary: declined
        ? `${agentName} declined this request. Open your dashboard to review other agent offers: ${url}`
        : `${agentName} sent an offer${offer.adult_price ? ` from ${usd(offer.adult_price)} per adult` : ''}. Log in to review, accept, upload passports, and pay: ${url}`,
    });
  } else return { ok: false, reason: 'template' };
  return r?.ok ? { ok: true } : { ok: false, reason: 'failed', error: r?.error || null };
}

/** The offer as [label, value] rows, with the price of everyone travelling. */
function offerRows(offer, details = {}) {
  const tiers = [['Adult', 'adults', 'adult_price'], ['Child (2-11)', 'children', 'child_price'], ['Infant (under 2)', 'infants', 'infant_price']];
  const going = tiers.map(([label, count, key]) => ({ label, n: Number(details?.[count]) || 0, price: offer[key] })).filter((t) => t.n > 0);
  const people = going.reduce((s, t) => s + t.n, 0);
  const total = people && going.every((t) => t.price != null) ? going.reduce((s, t) => s + t.n * t.price, 0) : null;
  const prices = tiers.filter(([, , key]) => offer[key] != null).map(([label, , key]) => [`${label} price`,
    key === 'adult_price' && offer.package_price?.adult > offer.adult_price ? `${usd(offer[key])} (offer price, normally ${usd(offer.package_price.adult)})` : usd(offer[key])]);
  const hotel = (name, stars) => (name ? `${name}${stars ? ` (${stars}★)` : ''}` : null);
  return [
    ['Package', offer.package_name],
    ...prices,
    ['Your total', total == null ? null : `${usd(total)} for ${people} traveller${people === 1 ? '' : 's'}`],
    ['Route', ROUTES[offer.route]],
    ['Dates', [offer.departure_date, offer.return_date].filter(Boolean).join(' to ')],
    ['Nights', offer.nights],
    ['Makkah hotel', hotel(offer.makkah_hotel, offer.makkah_stars)],
    ['Madinah hotel', hotel(offer.madinah_hotel, offer.madinah_stars)],
    ['Included', offer.inclusions?.join(', ')],
    ['Not included', offer.exclusions?.join(', ')],
  ].filter(([, v]) => v).map(([k, v]) => [k, maskContactText(String(v))]);
}

async function sendEmail({ rcp, reqRow, client, agentName, offer }) {
  if (rcp.status !== 'responded') return { ok: false, reason: 'not_an_offer' };
  if (!client?.email) return { ok: false, reason: 'no_email' };
  const ref = refOf(reqRow.id);
  const agent = maskContactText(agentName);
  const note = maskContactText(rcp.message || '');
  const rows = offerRows(offer, reqRow.details || {});
  const url = `${SITE()}/${requestPath(reqRow.id)}`;
  let result;
  try {
    await sendBrandedEmail({
      to: client.email,
      subject: `${agent} sent you an offer for your custom Umrah request #${ref}`,
      preheader: offer.adult_price ? `From ${usd(offer.adult_price)} per adult` : 'Open your dashboard to see it',
      bodyHtml: `
    <h2 style="margin:0 0 6px;font-size:20px;color:#064e3b">You have a new offer</h2>
    <p style="margin:0 0 16px;font-size:14px;line-height:22px;color:#374151">Assalamu alaikum ${esc(client.first_name || 'there')}, <strong>${esc(agent)}</strong> replied to your custom Umrah request #${esc(ref)}.</p>
    <table role="presentation" cellpadding="0" cellspacing="0" style="width:100%;border-collapse:collapse;margin:0 0 16px">${rows.map(([k, v]) => `
      <tr><td style="padding:6px 10px 6px 0;font-size:13px;color:#6b7280;vertical-align:top;width:130px">${esc(k)}</td>
      <td style="padding:6px 0;font-size:14px;color:#111827">${esc(v)}</td></tr>`).join('')}</table>
    ${note ? `<p style="margin:0 0 16px;font-size:14px;line-height:22px;color:#374151;white-space:pre-wrap"><strong>Message from the agent:</strong> ${esc(note)}</p>` : ''}
    <p style="margin:18px 0"><a href="${esc(url)}" style="display:inline-block;background:#059669;color:#fff;text-decoration:none;font-weight:600;padding:11px 20px;border-radius:10px">View offer</a></p>
    <p style="margin:0;font-size:13px;color:#6b7280">Accept it from your dashboard to add passports and pay. Always pay through UmrahMarket.</p>`,
      text: [`${agent} sent you an offer for your custom Umrah request #${ref}`, '', ...rows.map(([k, v]) => `${k}: ${v}`),
        ...(note ? ['', `Message from the agent: ${note}`] : []), '', `View offer: ${url}`].join('\n'),
    });
    result = { ok: true };
  } catch (err) {
    logger.error('[customOfferNotify] email failed', { recipientId: rcp.id, error: err.message });
    result = { ok: false, reason: 'failed', error: err.message };
  }
  const { error } = await supabase.from('custom_request_recipients')
    .update(result.ok ? { client_emailed_at: new Date().toISOString(), client_email_error: null } : { client_email_error: String(result.error).slice(0, 300) })
    .eq('id', rcp.id);
  if (error) logger.warn('[customOfferNotify] email status not saved (is sql/2026-12-24_custom_offer_client_email.sql run?)', { error: error.message });
  return result;
}

/**
 * WhatsApp + email to the client about this agent's reply. Never throws.
 * Returns { found, whatsapp: { ok, reason? }, email: { ok, reason? } }.
 */
export async function notifyClientOfOffer(recipientId) {
  try {
    const data = await load(recipientId);
    if (!data) return { found: false, whatsapp: { ok: false }, email: { ok: false } };
    const [whatsapp, email] = await Promise.all([
      sendWhatsApp(data).catch((err) => ({ ok: false, reason: 'failed', error: err.message })),
      sendEmail(data),
    ]);
    if (!whatsapp.ok) logger.warn('[customOfferNotify] WhatsApp not sent', { recipientId, reason: whatsapp.reason, error: whatsapp.error });
    return { found: true, whatsapp, email };
  } catch (err) {
    logger.error('[customOfferNotify] failed', { recipientId, error: err.message });
    return { found: true, whatsapp: { ok: false, reason: 'failed' }, email: { ok: false, reason: 'failed' } };
  }
}
