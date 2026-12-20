// services/passportReview.service.js
// Passport "two checks" rule:
//   1. automatic check  — verification_status 'verified' (expiry + photo match)
//                         or 'manual_review' (photo unreadable after 3 tries)
//   2. superadmin check — admin_review_status 'approved'
// Only a passport that passed BOTH is released to the agent (details + image).
//
// Also: the stage/label every screen shows, the pilgrim's in-app
// notifications, and the emails to superadmins / pilgrim / agent.
// Table columns: sql/2026-12-19_passport_review.sql.
import { supabaseAdmin } from '../config/supabase.js';
import logger from '../config/logger.js';
import { sendBrandedEmail, escapeEmailHtml as esc } from './email.service.js';
import { notifyProfile, notifyAdmins } from './whatsappNotify.js';

export class PassportReviewError extends Error {
  constructor(message, status = 400, code = undefined) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export const AUTO_PASSED = new Set(['verified', 'manual_review']);
const SITE = () => (process.env.FRONTEND_URL || process.env.APP_URL || 'https://www.umrahmarket.net').replace(/\/+$/, '');
const SUPERADMIN_EMAIL_GAP_MS = 60 * 60_000; // at most one email per passport per hour

const MISSING_CODES = new Set(['42703', 'PGRST204', '42P01', 'PGRST205']);
export const isMigrationMissing = (err) => MISSING_CODES.has(err?.code)
  || /admin_review_status|released_to_agent_at|failure_reason/i.test(String(err?.message || ''));
export const migrationError = () => new PassportReviewError(
  'Passport review is not set up yet: run sql/2026-12-19_passport_review.sql in Supabase.', 503, 'MIGRATION_REQUIRED',
);

// ── Release rule ─────────────────────────────────────────────────────────────
export const isReleasedToAgent = (row) => !!row
  && row.admin_review_status === 'approved'
  && AUTO_PASSED.has(row.verification_status);

// ── Failure reasons (codes stored in failure_reason) ─────────────────────────
export const FAILURE_TEXT = {
  already_expired: 'The passport has already expired.',
  insufficient_validity: 'The passport expires less than 6 months after the travel date.',
  invalid_expiry: 'The expiry date could not be read.',
  unreadable: 'The photo was not clear enough to read the passport.',
  mismatch: 'The photo did not match the details entered (name, number or expiry).',
  admin_rejected: 'Our team could not approve this passport.',
};

/**
 * One place that turns a passport row into what people see.
 * stage: not_submitted | retry | expired | manual_review | awaiting_approval | approved | rejected
 */
export function passportStage(row) {
  if (!row) {
    return { stage: 'not_submitted', tone: 'gray', label: 'Not uploaded', message: 'No passport uploaded yet.', canReupload: true };
  }
  const attemptsLeft = Math.max(0, 3 - (Number(row.attempts) || 0));
  const reason = FAILURE_TEXT[row.failure_reason] || null;

  if (row.admin_review_status === 'rejected') {
    return {
      stage: 'rejected', tone: 'red', label: 'Rejected · upload again',
      message: `${row.admin_review_note || FAILURE_TEXT.admin_rejected} Please upload a new, clear photo of the passport.`,
      canReupload: true,
    };
  }
  if (row.verification_status === 'expired_passport') {
    return {
      stage: 'expired', tone: 'red', label: 'Failed · passport validity',
      message: `${reason || FAILURE_TEXT.insufficient_validity} The passport must be valid for at least 6 months after travel. Please renew it and upload the new passport.`,
      canReupload: true,
    };
  }
  if (isReleasedToAgent(row)) {
    return { stage: 'approved', tone: 'green', label: 'Verified · shared with your agent', message: 'Both checks passed. Your agent can now see this passport.', canReupload: false };
  }
  if (row.verification_status === 'manual_review') {
    return {
      stage: 'manual_review', tone: 'amber', label: 'Failed automatic check · team reviewing',
      message: `${reason || FAILURE_TEXT.unreadable} Our team is checking it by hand. We will notify you, and your agent only receives it once it is approved.`,
      canReupload: false,
    };
  }
  if (row.verification_status === 'verified') {
    return {
      stage: 'awaiting_approval', tone: 'blue', label: 'Passed automatic check · awaiting approval',
      message: 'The automatic check passed. Our team does a final check before the passport is sent to your agent.',
      canReupload: false,
    };
  }
  if ((Number(row.attempts) || 0) > 0) {
    return {
      stage: 'retry', tone: 'red', label: 'Failed · try again',
      message: `${reason || FAILURE_TEXT.unreadable} ${attemptsLeft} attempt${attemptsLeft === 1 ? '' : 's'} left before our team reviews it by hand.`,
      canReupload: true,
    };
  }
  return { stage: 'not_submitted', tone: 'gray', label: 'Not uploaded', message: 'Please upload a photo of the passport.', canReupload: true };
}

const travelerName = (row) => row?.full_name || [row?.given_names, row?.surname].filter(Boolean).join(' ').trim() || 'Traveler';

// ── Low-level senders (never throw) ──────────────────────────────────────────
export async function notifyUser(userId, { type, title, body, data = {} }) {
  if (!userId) return;
  try {
    const { error } = await supabaseAdmin.from('user_notifications').insert({ user_id: userId, type, title, body, data });
    if (error) logger.error('[passport-review] in-app notification failed', { userId, type, error: error.message });
  } catch (err) {
    logger.error('[passport-review] in-app notification threw', { userId, type, error: err.message });
  }
}

async function emailTo(to, { subject, heading, lines, cta }) {
  if (!to) return;
  const bodyHtml = `
    <h2 style="margin:0 0 12px;font-size:20px;color:#064e3b">${esc(heading)}</h2>
    ${lines.map((l) => `<p style="margin:0 0 10px;font-size:15px;line-height:1.55;color:#374151">${esc(l)}</p>`).join('')}
    ${cta ? `<p style="margin:18px 0 0"><a href="${esc(cta.url)}" style="display:inline-block;background:#059669;color:#fff;text-decoration:none;font-weight:600;padding:11px 20px;border-radius:10px">${esc(cta.label)}</a></p>` : ''}`;
  try {
    await sendBrandedEmail({ to, subject, preheader: lines[0], bodyHtml, text: [heading, ...lines, cta ? `${cta.label}: ${cta.url}` : ''].join('\n\n') });
  } catch (err) {
    logger.error('[passport-review] email failed', { subject, error: err.message });
  }
}

async function activeSuperadminEmails() {
  const { data, error } = await supabaseAdmin.from('superadmin_credentials').select('email, status');
  if (error) { logger.error('[passport-review] could not load superadmins', { error: error.message }); return []; }
  return [...new Set((data || []).filter((a) => a.status === 'active' && a.email).map((a) => a.email))];
}

async function profileOf(id) {
  if (!id) return null;
  const { data } = await supabaseAdmin.from('profiles').select('id, first_name, last_name, email, company_name').eq('id', id).maybeSingle();
  return data || null;
}

async function packageOf(id) {
  if (!id) return null;
  const { data } = await supabaseAdmin.from('packages').select('id, name, created_by').eq('id', id).maybeSingle();
  return data || null;
}

const pkgName = (pkg) => pkg?.name || 'your package';

// ── After the automatic check ────────────────────────────────────────────────
/**
 * Called by passport.controller after every verify-image attempt.
 * Pilgrim: in-app notification for every failure and for "passed, awaiting approval".
 * Superadmins: email when a passport needs them (passed → approve, failed → review).
 */
export async function notifyAfterAutoCheck({ userId, packageId, travelerIndex = 0 }) {
  try {
    const { data: row, error } = await supabaseAdmin.from('passport_verifications')
      .select('id, user_id, package_id, traveler_index, full_name, given_names, surname, verification_status, attempts, failure_reason, admin_review_status, superadmin_notified_at')
      .eq('user_id', userId).eq('package_id', packageId).eq('traveler_index', travelerIndex).maybeSingle();
    if (error) { if (!isMigrationMissing(error)) logger.error('[passport-review] row lookup failed', { error: error.message }); return; }
    if (!row) return;

    const stage = passportStage(row);
    const name = travelerName(row);
    const pkg = await packageOf(packageId);
    const data = { passportId: row.id, packageId, travelerIndex, stage: stage.stage };

    if (['expired', 'retry', 'manual_review'].includes(stage.stage)) {
      await notifyUser(userId, { type: 'passport_failed', title: `Passport check failed: ${name}`, body: stage.message, data });
      const firstName = (await profileOf(userId))?.first_name || 'there';
      await notifyProfile('passport_failed', userId, {
        name: firstName, traveler: name,
        reason: stage.stage === 'manual_review'
          ? `${FAILURE_TEXT[row.failure_reason] || FAILURE_TEXT.unreadable} Our team is now checking it by hand.`
          : (FAILURE_TEXT[row.failure_reason] || FAILURE_TEXT.unreadable),
      });
    } else if (stage.stage === 'awaiting_approval') {
      await notifyUser(userId, { type: 'passport_awaiting', title: `Passport received: ${name}`, body: stage.message, data });
    }

    // Superadmins: only states that need a person (not the 1st/2nd retry).
    if (!['expired', 'manual_review', 'awaiting_approval'].includes(stage.stage)) return;
    const last = row.superadmin_notified_at ? new Date(row.superadmin_notified_at).getTime() : 0;
    if (Date.now() - last < SUPERADMIN_EMAIL_GAP_MS) return;

    const recipients = await activeSuperadminEmails();
    if (!recipients.length) return;
    const owner = await profileOf(userId);
    const who = [owner?.first_name, owner?.last_name].filter(Boolean).join(' ') || owner?.email || 'A pilgrim';
    const headline = stage.stage === 'awaiting_approval'
      ? 'Passport waiting for your approval'
      : stage.stage === 'expired' ? 'Passport failed: validity' : 'Passport failed automatic check';
    const lines = [
      `${who} uploaded a passport for ${name} (${pkgName(pkg)}).`,
      stage.stage === 'awaiting_approval'
        ? 'It passed the automatic check. Approve it to send it to the agent, or reject it.'
        : `${stage.label}. ${FAILURE_TEXT[row.failure_reason] || ''}`.trim(),
      'The agent does not receive the passport until it is approved.',
    ];
    const cta = { label: 'Open passport reviews', url: `${SITE()}/superadmin/dashboard` };
    await notifyAdmins('admin_passport_review', {
      traveler: name, package: pkgName(pkg),
      status: stage.stage === 'awaiting_approval' ? 'passed the automatic check and is waiting for approval'
        : stage.stage === 'expired' ? 'failed the 6-month validity check' : 'failed the automatic check and needs a manual review',
    });
    await Promise.all(recipients.map((to) => emailTo(to, { subject: `[UmrahMarket] ${headline}: ${name}`, heading: headline, lines, cta })));
    await supabaseAdmin.from('passport_verifications').update({ superadmin_notified_at: new Date().toISOString() }).eq('id', row.id);
  } catch (err) {
    logger.error('[passport-review] notifyAfterAutoCheck failed', { userId, packageId, travelerIndex, error: err.message });
  }
}

// ── Superadmin queue ─────────────────────────────────────────────────────────
const ROW_FIELDS = 'id, user_id, package_id, traveler_index, booking_id, full_name, given_names, surname, passport_number, passport_country, nationality, date_of_birth, passport_expiry, travel_date, verification_status, verified, attempts, ocr_confidence, match_score, match_details, image_key, passport_image_url, failure_reason, admin_review_status, admin_review_note, admin_reviewed_by, admin_reviewed_at, released_to_agent_at, last_attempt_at, updated_at';

// awaiting = passed the automatic check; manual = failed it 3 times, a person
// must look at the photo; not_uploaded = booked but no passport photo yet.
export const REVIEW_FILTERS = ['awaiting', 'manual', 'failed', 'not_uploaded', 'approved', 'rejected', 'all'];
const COUNTED = ['awaiting', 'manual', 'failed', 'not_uploaded'];
const DEAD_BOOKING = new Set(['cancelled', 'canceled', 'refunded']);

function applyFilter(q, filter) {
  switch (filter) {
    case 'awaiting': return q.eq('admin_review_status', 'pending').eq('verification_status', 'verified');
    case 'manual': return q.eq('admin_review_status', 'pending').eq('verification_status', 'manual_review');
    case 'failed': return q.eq('admin_review_status', 'pending').or('verification_status.eq.expired_passport,and(verification_status.eq.pending,attempts.gt.0)');
    case 'approved': return q.eq('admin_review_status', 'approved');
    case 'rejected': return q.eq('admin_review_status', 'rejected');
    default: return q;
  }
}

const hasImage = (row) => !!row.image_key || (!!row.passport_image_url && !String(row.passport_image_url).startsWith('pending://'));

async function nameMaps(userIds, pkgIds) {
  const [{ data: profiles }, { data: pkgs }] = await Promise.all([
    userIds.length ? supabaseAdmin.from('profiles').select('id, first_name, last_name, email, phone').in('id', userIds) : { data: [] },
    pkgIds.length ? supabaseAdmin.from('packages').select('id, name, created_by').in('id', pkgIds) : { data: [] },
  ]);
  const agentIds = [...new Set((pkgs || []).map((p) => p.created_by).filter(Boolean))];
  const { data: agents } = agentIds.length
    ? await supabaseAdmin.from('profiles').select('id, company_name, first_name, last_name').in('id', agentIds)
    : { data: [] };
  return {
    P: new Map((profiles || []).map((p) => [p.id, p])),
    K: new Map((pkgs || []).map((p) => [p.id, p])),
    A: new Map((agents || []).map((a) => [a.id, a])),
  };
}

const personName = (p) => [p?.first_name, p?.last_name].filter(Boolean).join(' ') || null;
const agentLabel = (a) => a?.company_name || personName(a);

/**
 * Bookings (not cancelled) whose pilgrim has no passport photo for that package.
 * A row that exists but holds no image ('pending://no-image') counts as missing.
 */
async function findMissingUploads({ limit = 500 } = {}) {
  const { data: bookings, error } = await supabaseAdmin
    .from('bookings').select('id, user_id, package_id, status, created_at')
    .order('created_at', { ascending: false }).limit(limit);
  if (error) throw new PassportReviewError('Could not load bookings', 500);
  const live = (bookings || []).filter((b) => b.user_id && b.package_id && !DEAD_BOOKING.has(String(b.status || '').toLowerCase()));
  if (!live.length) return [];

  const userIds = [...new Set(live.map((b) => b.user_id))];
  const { data: rows, error: rowErr } = await supabaseAdmin
    .from('passport_verifications').select('user_id, package_id, image_key, passport_image_url').in('user_id', userIds);
  if (rowErr) { if (isMigrationMissing(rowErr)) throw migrationError(); throw new PassportReviewError('Could not load passports', 500); }
  const uploaded = new Set((rows || []).filter(hasImage).map((r) => `${r.user_id}:${r.package_id}`));

  const seen = new Set();
  return live.filter((b) => {
    const k = `${b.user_id}:${b.package_id}`;
    if (uploaded.has(k) || seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

const NOT_UPLOADED_STAGE = { stage: 'not_submitted', tone: 'gray', label: 'Not uploaded', message: 'The pilgrim has booked but not uploaded a passport photo yet.', canReupload: true };

async function listMissingUploads(limit) {
  const missing = (await findMissingUploads()).slice(0, limit);
  const { P, K, A } = await nameMaps(
    [...new Set(missing.map((b) => b.user_id))],
    [...new Set(missing.map((b) => b.package_id))],
  );
  return missing.map((b) => {
    const owner = P.get(b.user_id) || {};
    const pkg = K.get(b.package_id) || {};
    return {
      id: `booking-${b.id}`,
      kind: 'not_uploaded',
      bookingId: b.id,
      bookingStatus: b.status || null,
      bookedAt: b.created_at,
      travelerName: personName(owner) || 'Pilgrim',
      travelerIndex: 0,
      pilgrim: { id: b.user_id, name: personName(owner), email: owner.email || null, phone: owner.phone || null },
      packageId: b.package_id,
      packageName: pkgName(pkg),
      agentName: agentLabel(A.get(pkg.created_by)),
      uploaded: false,
      hasImage: false,
      needsManualReview: false,
      stage: NOT_UPLOADED_STAGE,
    };
  });
}

async function bucketCounts() {
  const counts = {};
  await Promise.all(COUNTED.map(async (b) => {
    if (b === 'not_uploaded') {
      try { counts[b] = (await findMissingUploads()).length; } catch { counts[b] = 0; }
      return;
    }
    const { count } = await applyFilter(supabaseAdmin.from('passport_verifications').select('id', { count: 'exact', head: true }), b);
    counts[b] = count || 0;
  }));
  return counts;
}

export async function listForReview(filter = 'awaiting', { limit = 100 } = {}) {
  const f = REVIEW_FILTERS.includes(filter) ? filter : 'awaiting';
  if (f === 'not_uploaded') {
    const [data, counts] = await Promise.all([listMissingUploads(Math.min(200, limit)), bucketCounts()]);
    return { counts, data };
  }
  const { data, error } = await applyFilter(
    supabaseAdmin.from('passport_verifications').select(ROW_FIELDS), f,
  ).order('last_attempt_at', { ascending: false }).limit(Math.min(200, limit));
  if (error) { if (isMigrationMissing(error)) throw migrationError(); throw new PassportReviewError('Could not load passports', 500); }

  const rows = data || [];
  const [{ P, K, A }, counts] = await Promise.all([
    nameMaps(
      [...new Set(rows.map((r) => r.user_id).filter(Boolean))],
      [...new Set(rows.map((r) => r.package_id).filter(Boolean))],
    ),
    bucketCounts(),
  ]);

  return {
    counts,
    data: rows.map((r) => {
      const owner = P.get(r.user_id) || {};
      const pkg = K.get(r.package_id) || {};
      const agent = A.get(pkg.created_by) || {};
      return {
        id: r.id,
        kind: 'passport',
        travelerName: travelerName(r),
        travelerIndex: r.traveler_index ?? 0,
        pilgrim: { id: r.user_id, name: personName(owner), email: owner.email || null, phone: owner.phone || null },
        packageId: r.package_id,
        packageName: pkgName(pkg),
        agentName: agentLabel(agent),
        uploaded: hasImage(r),
        needsManualReview: r.verification_status === 'manual_review' && r.admin_review_status === 'pending',
        passportNumber: r.passport_number,
        passportCountry: r.passport_country,
        nationality: r.nationality,
        dateOfBirth: r.date_of_birth,
        passportExpiry: r.passport_expiry,
        travelDate: r.travel_date,
        verificationStatus: r.verification_status,
        attempts: r.attempts || 0,
        ocrConfidence: r.ocr_confidence,
        matchScore: r.match_score,
        matchDetails: r.match_details || null,
        failureReason: r.failure_reason || null,
        failureText: FAILURE_TEXT[r.failure_reason] || null,
        adminReviewStatus: r.admin_review_status,
        adminReviewNote: r.admin_review_note,
        adminReviewedBy: r.admin_reviewed_by,
        adminReviewedAt: r.admin_reviewed_at,
        releasedToAgentAt: r.released_to_agent_at,
        hasImage: hasImage(r),
        stage: passportStage(r),
        lastAttemptAt: r.last_attempt_at,
        updatedAt: r.updated_at,
      };
    }),
  };
}

export async function loadRow(id) {
  const { data, error } = await supabaseAdmin.from('passport_verifications').select(ROW_FIELDS).eq('id', id).maybeSingle();
  if (error) { if (isMigrationMissing(error)) throw migrationError(); throw new PassportReviewError('Could not load the passport', 500); }
  if (!data) throw new PassportReviewError('Passport not found', 404);
  return data;
}

/** Superadmin approves: passport is released to the agent. */
export async function approvePassport(id, reviewer, note = '') {
  const row = await loadRow(id);
  if (row.admin_review_status === 'approved') throw new PassportReviewError('This passport is already approved.', 409);
  if (row.verification_status === 'expired_passport') {
    throw new PassportReviewError('This passport does not meet the 6-month validity rule and cannot be approved. Reject it so the pilgrim uploads a renewed passport.', 422);
  }
  if (!AUTO_PASSED.has(row.verification_status)) {
    throw new PassportReviewError('This passport has not finished the automatic check yet (the pilgrim still has attempts left).', 422);
  }
  if (!hasImage(row)) throw new PassportReviewError('There is no passport image to approve.', 422);

  const now = new Date().toISOString();
  const { data, error } = await supabaseAdmin.from('passport_verifications').update({
    admin_review_status: 'approved',
    admin_review_note: String(note || '').trim().slice(0, 500) || null,
    admin_reviewed_by: String(reviewer || 'superadmin'),
    admin_reviewed_at: now,
    released_to_agent_at: now,
    updated_at: now,
  }).eq('id', id).eq('admin_review_status', row.admin_review_status).select('id');
  if (error) { if (isMigrationMissing(error)) throw migrationError(); throw new PassportReviewError('Could not approve the passport', 500); }
  if (!data?.length) throw new PassportReviewError('Someone else just reviewed this passport. Refresh and try again.', 409);

  const name = travelerName(row);
  const [owner, pkg] = await Promise.all([profileOf(row.user_id), packageOf(row.package_id)]);
  await notifyUser(row.user_id, {
    type: 'passport_approved', title: `Passport approved: ${name}`,
    body: `Both checks passed. The passport has been shared with your agent for ${pkgName(pkg)}.`,
    data: { passportId: row.id, packageId: row.package_id, travelerIndex: row.traveler_index, stage: 'approved' },
  });
  await emailTo(owner?.email, {
    subject: `Passport approved: ${name}`, heading: 'Passport approved',
    lines: [`The passport for ${name} passed both checks.`, `It has been shared with your agent for ${pkgName(pkg)}.`],
    cta: { label: 'Open my dashboard', url: `${SITE()}/client/dashboard` },
  });
  await notifyProfile('passport_approved', row.user_id, { name: owner?.first_name || 'there', traveler: name, package: pkgName(pkg) });
  const agent = await profileOf(pkg?.created_by);
  await notifyProfile('agent_passport_ready', agent?.id, { name: agent?.first_name || agent?.company_name || 'there', traveler: name, package: pkgName(pkg) });
  await notifyUser(agent?.id, {
    type: 'passport_released', title: `Passport ready: ${name}`,
    body: `A verified passport for ${name} (${pkgName(pkg)}) is now available in your clients list.`,
    data: { packageId: row.package_id, travelerIndex: row.traveler_index },
  });
  await emailTo(agent?.email, {
    subject: `Verified passport ready: ${name}`, heading: 'Verified passport ready',
    lines: [`The passport for ${name} on ${pkgName(pkg)} passed UmrahMarket's checks.`, 'You can view it next to the pilgrim in your dashboard (Clients).'],
    cta: { label: 'Open agent dashboard', url: `${SITE()}/agent/dashboard` },
  });
  return { id, name };
}

/** Superadmin rejects: pilgrim must upload again (attempts reset). */
export async function rejectPassport(id, reviewer, reason) {
  const text = String(reason || '').replace(/\s+/g, ' ').trim();
  if (text.length < 5 || text.length > 500) throw new PassportReviewError('Give a reason of 5–500 characters (the pilgrim sees it).', 422);
  const row = await loadRow(id);
  if (row.admin_review_status === 'rejected') throw new PassportReviewError('This passport is already rejected.', 409);

  const now = new Date().toISOString();
  const { data, error } = await supabaseAdmin.from('passport_verifications').update({
    admin_review_status: 'rejected',
    admin_review_note: text,
    admin_reviewed_by: String(reviewer || 'superadmin'),
    admin_reviewed_at: now,
    released_to_agent_at: null,
    failure_reason: 'admin_rejected',
    // The pilgrim has to upload a new photo: back to the start, 3 fresh tries.
    verification_status: 'pending',
    verified: false,
    verified_at: null,
    attempts: 0,
    updated_at: now,
  }).eq('id', id).eq('admin_review_status', row.admin_review_status).select('id');
  if (error) { if (isMigrationMissing(error)) throw migrationError(); throw new PassportReviewError('Could not reject the passport', 500); }
  if (!data?.length) throw new PassportReviewError('Someone else just reviewed this passport. Refresh and try again.', 409);

  const name = travelerName(row);
  const [owner, pkg] = await Promise.all([profileOf(row.user_id), packageOf(row.package_id)]);
  await notifyUser(row.user_id, {
    type: 'passport_rejected', title: `Passport rejected: ${name}`,
    body: `${text} Please upload a new, clear photo of the passport from your dashboard (My passports).`,
    data: { passportId: row.id, packageId: row.package_id, travelerIndex: row.traveler_index, stage: 'rejected' },
  });
  await notifyProfile('passport_rejected', row.user_id, { name: owner?.first_name || 'there', traveler: name, reason: text });
  await emailTo(owner?.email, {
    subject: `Action needed: passport for ${name}`, heading: 'Please upload the passport again',
    lines: [`We could not approve the passport for ${name} (${pkgName(pkg)}).`, `Reason: ${text}`, 'Open your dashboard, go to My passports and upload a new, clear photo.'],
    cta: { label: 'Upload passport', url: `${SITE()}/client/dashboard` },
  });
  return { id, name };
}

// ── Pilgrim's own passports ──────────────────────────────────────────────────
export async function listMine(userId) {
  const { data, error } = await supabaseAdmin.from('passport_verifications').select(ROW_FIELDS)
    .eq('user_id', userId).order('package_id').order('traveler_index');
  if (error) { if (isMigrationMissing(error)) throw migrationError(); throw new PassportReviewError('Could not load your passports', 500); }
  const pkgIds = [...new Set((data || []).map((r) => r.package_id).filter(Boolean))];
  const { data: pkgs } = pkgIds.length
    ? await supabaseAdmin.from('packages').select('id, name, available_from, available_to').in('id', pkgIds)
    : { data: [] };
  const K = new Map((pkgs || []).map((p) => [p.id, p]));
  return (data || []).map((r) => {
    const pkg = K.get(r.package_id) || {};
    const pn = r.passport_number ? String(r.passport_number) : '';
    return {
      id: r.id,
      packageId: r.package_id,
      package: { id: r.package_id, name: pkgName(pkg), available_from: pkg.available_from || null, available_to: pkg.available_to || null },
      travelerIndex: r.traveler_index ?? 0,
      travelerName: travelerName(r),
      passportNumberMasked: pn ? `${'•'.repeat(Math.max(0, pn.length - 3))}${pn.slice(-3)}` : null,
      passportExpiry: r.passport_expiry,
      attempts: r.attempts || 0,
      attemptsLeft: Math.max(0, 3 - (r.attempts || 0)),
      hasImage: hasImage(r),
      stage: passportStage(r),
      reviewedAt: r.admin_reviewed_at,
      releasedToAgentAt: r.released_to_agent_at,
      lastAttemptAt: r.last_attempt_at,
    };
  });
}

export { hasImage, travelerName };
