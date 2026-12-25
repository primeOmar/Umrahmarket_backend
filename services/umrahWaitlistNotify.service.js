// services/umrahWaitlistNotify.service.js
// Messages for the Umrah waiting list: "we have your passport" (once, for the
// first passport) and "Umrah is open again" with packages for each budget.
// WhatsApp and email are independent: one failing never stops the other.
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { sendBrandedEmail, escapeEmailHtml as esc } from './email.service.js';
import { notifyUser } from './passportReview.service.js';
import { sendTemplate, templateSid } from './whatsappNotify.js';
import { optedOutNumbers } from './whatsappBroadcast.service.js';
import { linkToken, linkUrl } from './umrahWaitlistLink.service.js';
import { matchPackages, must, openPackages, passportsOf } from './umrahWaitlist.service.js';

const LIST = 'umrah_waitlist';
const SITE = () => (process.env.FRONTEND_URL || process.env.APP_URL || 'https://www.umrahmarket.net').replace(/\/+$/, '');
const usd = (n) => `$${Number(n).toLocaleString('en-US', { maximumFractionDigits: 0 })}`;
const P = (html) => `<p style="margin:0 0 14px;font-size:15px;line-height:1.55;color:#374151">${html}</p>`;
const button = (href, label) => `<p style="margin:20px 0 0"><a href="${esc(href)}" style="display:inline-block;background:#059669;color:#fff;text-decoration:none;font-weight:600;padding:12px 22px;border-radius:10px">${esc(label)}</a></p>`;
const dashboard = () => `${SITE()}/client/dashboard?tab=waitlist`;
const profileOf = async (id) => (await supabaseAdmin.from('profiles').select('id, first_name, email, phone, whatsapp_opt_in, email_verified').eq('id', id).maybeSingle()).data;

async function whatsapp(key, entry, profile, values) {
  if (!templateSid(key)) return { ok: false, reason: 'template' };
  const stopped = profile?.whatsapp_opt_in === false || (await optedOutNumbers([entry.phone])).size > 0;
  if (stopped) return { ok: false, reason: 'opted_out' };
  const r = await sendTemplate(key, { to: entry.phone, values, meta: { recipientType: 'client', recipientId: entry.user_id } });
  return r.ok ? { ok: true } : { ok: false, reason: 'failed', error: r.error };
}
async function email(profile, mail) {
  if (!profile?.email) return { ok: false, reason: 'no_email' };
  try { await sendBrandedEmail({ to: profile.email, ...mail }); return { ok: true }; }
  catch (err) { logger.error('[waitlist] email failed', { error: err.message }); return { ok: false, reason: 'failed' }; }
}

/**
 * Called after a passport is saved. Email and WhatsApp go out for the first
 * passport only, so a family adding five is not messaged five times; every
 * passport gets a bell notification. While the account is not active, both
 * carry the same link: it activates the account, signs in and opens the
 * waiting list. Never throws.
 */
export async function notifyPassportReceived(userId, travellerName) {
  try {
    await notifyUser(userId, {
      type: 'waitlist_passport', title: 'Passport received',
      body: `We have saved the passport for ${travellerName}. We will tell you as soon as Umrah reopens.`,
    });
    const [entry] = must(await supabaseAdmin.from(LIST).update({ received_notified_at: new Date().toISOString() })
      .eq('user_id', userId).is('received_notified_at', null).select('*')) || [];
    if (!entry) return;
    const profile = await profileOf(userId);
    const name = profile?.first_name || 'there';
    const token = linkToken(profile, entry);
    const activate = !!token && !profile.email_verified;
    const link = token ? linkUrl(token) : dashboard();
    await Promise.all([
      // The older template (its button only opens the site) goes out until WhatsApp
      // approves the newer one, and to numbers never proven with a code.
      token && entry.phone_verified_at && templateSid('waitlist_activate')
        ? whatsapp('waitlist_activate', entry, profile, { name, traveler: travellerName, token })
        : whatsapp('waitlist_passport_received', entry, profile, { name, traveler: travellerName }),
      email(profile, {
        subject: activate ? 'We have your passport: open your account' : 'We have received your passport',
        preheader: activate ? 'One tap opens your account and your waiting list.' : 'You are on the Umrah waiting list. We will tell you when Umrah reopens.',
        bodyHtml: P(`Assalamu alaikum ${esc(name)},`)
          + P(`We have received the passport for <strong>${esc(travellerName)}</strong>, and you are on the UmrahMarket waiting list.`)
          + (activate ? P('Tap the button to activate your UmrahMarket account. You will see your details, your progress, and packages for your budget.') + button(link, 'Open my waiting list')
            + '<p style="margin:12px 0 22px;font-size:13px;color:#6b7280">This link signs you in, so do not share it. It works for 30 days. If you did not join the waiting list, ignore this email.</p>' : '')
          + P('We will email and WhatsApp you as soon as Umrah reopens, with packages that match your budget. Your passport is saved, so booking will be quicker.')
          + P('This is not a booking and nothing has been charged. Your passport is stored privately and is only shared with an agent if you book. You can change your details or leave the list at any time.')
          + (activate ? '' : button(link, 'View my details')),
        text: `Assalamu alaikum ${name},\n\nWe have received the passport for ${travellerName}, and you are on the UmrahMarket waiting list. We will email and WhatsApp you as soon as Umrah reopens, with packages that match your budget.\n\nThis is not a booking and nothing has been charged. ${activate ? `Open this link to activate your account and see your waiting list: ${link}\n\nIt signs you in, so do not share it. It works for 30 days. If you did not join the waiting list, ignore this email.` : `View or change your details: ${link}`}`,
      }),
    ]);
  } catch (err) { logger.error('[waitlist] passport received message failed', { userId, error: err.message }); }
}

/** The same link by email, for people who ask for it again. Returns whether there was one to send. */
export async function sendLinkEmail(profile, entry) {
  const token = linkToken(profile, entry);
  if (!token) return false;
  const url = linkUrl(token);
  const name = profile.first_name || 'there';
  await email(profile, {
    subject: 'Open your UmrahMarket waiting list', preheader: 'One tap opens your account and your waiting list.',
    bodyHtml: P(`Assalamu alaikum ${esc(name)},`) + P('Tap the button to open your account and your waiting list.') + button(url, 'Open my waiting list')
      + '<p style="margin:12px 0 0;font-size:13px;color:#6b7280">This link signs you in, so do not share it. It works for 30 days. If you did not ask for it, ignore this email.</p>',
    text: `Assalamu alaikum ${name},\n\nOpen your account and your waiting list: ${url}\n\nThis link signs you in, so do not share it. It works for 30 days. If you did not ask for it, ignore this email.`,
  });
  return true;
}

/** "3 packages within your budget, from $1,450 per adult" (fits a WhatsApp variable). */
export function offersText(matches) {
  if (!matches.length) return 'new Umrah packages arriving from verified agents';
  const from = usd(Math.min(...matches.map((m) => m.priceUsd)));
  const n = `${matches.length} package${matches.length === 1 ? '' : 's'}`;
  return matches[0].inBudget ? `${n} within your budget, from ${from} per adult` : `${n} close to your budget, from ${from} per adult`;
}

function packagesHtml(matches) {
  return matches.map((m) => `<table role="presentation" width="100%" style="margin:0 0 10px;border:1px solid #d1fae5;border-radius:12px"><tr><td style="padding:14px 16px">
    <a href="${esc(`${SITE()}/package/${m.id}`)}" style="font-size:15px;font-weight:700;color:#065f46;text-decoration:none">${esc(m.name)}</a>
    <p style="margin:4px 0 0;font-size:14px;color:#374151"><strong>${usd(m.priceUsd)}</strong> per adult${m.duration ? ` · ${esc(m.duration)} days` : ''}${m.availableFrom ? ` · departs ${esc(new Date(m.availableFrom).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }))}` : ''}</p>
  </td></tr></table>`).join('');
}

/** Tell one person Umrah is open. Records the result on their entry. */
export async function sendReopened(entry, packages) {
  const [profile, passports] = await Promise.all([profileOf(entry.user_id), passportsOf(entry.user_id)]);
  const matches = matchPackages(packages, entry, { phone: profile?.phone, passports });
  const offers = offersText(matches);
  const name = profile?.first_name || 'there';
  const token = linkToken(profile, entry);
  const link = token ? linkUrl(token) : dashboard();
  const intro = !matches.length ? 'Agents are adding their new packages now. Open your dashboard to see them as they arrive.'
    : matches[0].inBudget ? 'These packages are within the budget you gave us:' : 'Nothing is within your budget yet. These are the closest:';
  const [w, e] = await Promise.all([
    // As above: the older template until WhatsApp approves the one with their link.
    token && entry.phone_verified_at && templateSid('waitlist_open_link')
      ? whatsapp('waitlist_open_link', entry, profile, { name, offers, token })
      : whatsapp('waitlist_umrah_open', entry, profile, { name, offers }),
    email(profile, {
      subject: 'Umrah is open again', preheader: `We have ${offers}.`,
      bodyHtml: P(`Assalamu alaikum ${esc(name)},`) + P('Good news: Umrah is open again. You asked us to tell you.') + P(esc(intro))
        + packagesHtml(matches) + button(link, 'See my packages'),
      text: `Assalamu alaikum ${name},\n\nGood news: Umrah is open again. You asked us to tell you.\n\n${intro}\n${matches.map((m) => `- ${m.name}: ${usd(m.priceUsd)} per adult, ${SITE()}/package/${m.id}`).join('\n')}\n\nSee and book: ${link}`,
    }),
  ]);
  const ok = w.ok || e.ok;
  await notifyUser(entry.user_id, { type: 'waitlist_open', title: 'Umrah is open again', body: `We have ${offers}. Open your waiting list to see them.` });
  const result = { whatsapp: w.ok ? 'sent' : w.reason, email: e.ok ? 'sent' : e.reason, packages: matches.length, in_budget: !!matches[0]?.inBudget };
  // Neither got through: stays "not told", so it is tried again next time.
  must(await supabaseAdmin.from(LIST).update({ reopen_result: result, reopened_notified_at: ok ? new Date().toISOString() : null }).eq('id', entry.id));
  return { ok, ...result };
}

/** Claim an entry so two admins (or a double click) never message a person twice. */
async function claim(entry, force) {
  const now = new Date().toISOString();
  let q = supabaseAdmin.from(LIST).update({ reopened_notified_at: now, reopen_tried_at: now }).eq('id', entry.id);
  if (!force) q = q.is('reopened_notified_at', null);
  return (must(await q.select('id')) || []).length > 0;
}

/**
 * Tell the next `limit` people who have not been told. The dashboard calls
 * this until `remaining` is 0, passing back `since`, so someone whose messages
 * failed is tried once per run and not in a loop.
 */
export async function announceBatch({ since = null, limit = 10 } = {}) {
  const runStart = since || new Date().toISOString();
  const rows = [];
  for (let from = 0; ; from += 1000) {
    const page = must(await supabaseAdmin.from(LIST).select('*').is('reopened_notified_at', null).order('created_at').range(from, from + 999)) || [];
    rows.push(...page);
    if (page.length < 1000) break;
  }
  const due = rows.filter((r) => !r.reopen_tried_at || new Date(r.reopen_tried_at) < new Date(runStart));
  const packages = due.length ? await openPackages() : [];
  let sent = 0; let failed = 0;
  for (const entry of due.slice(0, limit)) {
    try {
      if (!(await claim(entry))) continue;
      if ((await sendReopened(entry, packages)).ok) sent++; else failed++;
    } catch (err) {
      failed++;
      logger.error('[waitlist] reopening message failed', { id: entry.id, error: err.message });
    }
  }
  return { since: runStart, sent, failed, remaining: Math.max(0, due.length - limit) };
}

/** One person, also when they were already told. */
export async function announceOne(entry) {
  await claim(entry, true);
  return sendReopened(entry, await openPackages());
}
