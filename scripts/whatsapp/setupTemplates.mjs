#!/usr/bin/env node
// Create UmrahMarket's WhatsApp templates in Twilio and submit them to WhatsApp.
//
//   node scripts/whatsapp/setupTemplates.mjs                 # dry run: show what would be created
//   node scripts/whatsapp/setupTemplates.mjs --create        # create missing templates in Twilio
//   node scripts/whatsapp/setupTemplates.mjs --create --submit   # …and submit them for WhatsApp approval
//   node scripts/whatsapp/setupTemplates.mjs --status        # approval status of every template
//   node scripts/whatsapp/setupTemplates.mjs --only=passport_failed,agent_new_booking
//   node scripts/whatsapp/setupTemplates.mjs --audience=agent
//
// Needs (in .env or the shell): TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN
// Image (card) templates also need:
//   WHATSAPP_MEDIA_BASE_URL   public https host the images live on, e.g. your R2
//                             public URL (defaults to CLOUDFLARE_R2_PUBLIC_URL)
//   WHATSAPP_SAMPLE_IMAGE     path under that host of a real JPG/PNG WhatsApp can
//                             fetch for review, e.g. whatsapp/sample.jpg
// Optional: WHATSAPP_SITE_URL (default https://www.umrahmarket.net) for buttons.
//
// Safe to re-run: a template whose name already exists in Twilio is reused,
// never duplicated. Prints the env lines to paste into Render at the end.
import 'dotenv/config';
import { TEMPLATES, contentCreateBody, lintTemplate, usesMedia } from '../../services/whatsappTemplates.catalog.js';

const args = new Map(process.argv.slice(2).map((a) => { const [k, v] = a.replace(/^--/, '').split('='); return [k, v ?? true]; }));
const CREATE = args.has('create');
const SUBMIT = args.has('submit');
const STATUS = args.has('status');
const only = args.get('only') ? new Set(String(args.get('only')).split(',')) : null;
const audience = args.get('audience') || null;

const SID = process.env.TWILIO_ACCOUNT_SID;
const TOKEN = process.env.TWILIO_AUTH_TOKEN;
const SITE = (process.env.WHATSAPP_SITE_URL || 'https://www.umrahmarket.net').replace(/\/+$/, '');
const MEDIA = (process.env.WHATSAPP_MEDIA_BASE_URL || process.env.CLOUDFLARE_R2_PUBLIC_URL || '').replace(/\/+$/, '');
const SAMPLE_IMAGE = String(process.env.WHATSAPP_SAMPLE_IMAGE || '').replace(/^\/+/, '');

const API = 'https://content.twilio.com/v1';
const auth = 'Basic ' + Buffer.from(`${SID}:${TOKEN}`).toString('base64');

async function api(method, path, body) {
  const res = await fetch(`${API}${path}`, {
    method,
    headers: { Authorization: auth, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json; try { json = text ? JSON.parse(text) : {}; } catch { json = { raw: text }; }
  if (!res.ok) throw new Error(`${method} ${path} → ${res.status}: ${json.message || text.slice(0, 300)}`);
  return json;
}

async function listExisting() {
  const byName = new Map();
  let url = '/Content?PageSize=200';
  while (url) {
    const page = await api('GET', url);
    for (const c of page.contents || []) byName.set(c.friendly_name, c);
    const next = page.meta?.next_page_url;
    url = next ? next.replace(API, '') : null;
  }
  return byName;
}

async function approvalStatus(sid) {
  try {
    const r = await api('GET', `/Content/${sid}/ApprovalRequests`);
    const wa = r.whatsapp || {};
    return { status: wa.status || 'not submitted', reason: wa.rejection_reason || '' };
  } catch (e) { return { status: 'unknown', reason: e.message }; }
}

const pick = TEMPLATES.filter((t) => (!only || only.has(t.key)) && (!audience || t.audience === audience));

// ── 1. Lint (always) ────────────────────────────────────────────────────────
let lintFailed = false;
for (const t of pick) {
  const p = lintTemplate(t);
  if (p.length) { lintFailed = true; console.error(`✗ ${t.key}: ${p.join('; ')}`); }
}
if (lintFailed) { console.error('\nFix the template definitions above first (services/whatsappTemplates.catalog.js).'); process.exit(1); }

const mediaReady = !!(MEDIA && SAMPLE_IMAGE);
const bodyFor = (t) => {
  const b = contentCreateBody(t, { site: SITE, media: MEDIA || 'https://MEDIA-BASE-URL-NOT-SET' });
  if (usesMedia(t) && t.vars[0] === 'image_path') b.variables['1'] = SAMPLE_IMAGE || 'whatsapp/sample.jpg';
  return b;
};

// ── 2. Dry run ──────────────────────────────────────────────────────────────
if (!CREATE && !STATUS) {
  console.log(`Dry run: ${pick.length} templates (nothing is sent to Twilio). Buttons use ${SITE}.\n`);
  for (const t of pick) {
    console.log(`── ${t.key}  [${t.audience} · ${t.category}${t.existing ? ' · already used by code' : ''}]  → ${t.envVar}`);
    console.log(JSON.stringify(bodyFor(t), null, 2));
    console.log();
  }
  if (!mediaReady) console.log('Note: image templates need WHATSAPP_MEDIA_BASE_URL (or CLOUDFLARE_R2_PUBLIC_URL) and WHATSAPP_SAMPLE_IMAGE before --create.');
  console.log('Run again with --create (and --submit) to set them up.');
  process.exit(0);
}

if (!SID || !TOKEN) { console.error('TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN must be set.'); process.exit(1); }

// ── 3. Create / submit / status ─────────────────────────────────────────────
const existing = await listExisting();
const envLines = [];
const summary = [];
const saved = [];

for (const t of pick) {
  let content = existing.get(t.key) || null;
  const envSid = String(process.env[t.envVar] || '').trim();

  if (!content && CREATE) {
    if (usesMedia(t) && !mediaReady) {
      summary.push([t.key, 'skipped', 'image templates need WHATSAPP_MEDIA_BASE_URL + WHATSAPP_SAMPLE_IMAGE']);
      continue;
    }
    content = await api('POST', '/Content', bodyFor(t));
    console.log(`+ created ${t.key} → ${content.sid}`);
  }
  if (!content) {
    summary.push([t.key, envSid ? 'in env, not in this Twilio account' : 'not created', '']);
    continue;
  }

  let { status, reason } = await approvalStatus(content.sid);
  if (SUBMIT && ['not submitted', 'unsubmitted', 'rejected'].includes(String(status).toLowerCase())) {
    try {
      await api('POST', `/Content/${content.sid}/ApprovalRequests/whatsapp`, { name: t.key, category: t.category });
      ({ status, reason } = await approvalStatus(content.sid));
      console.log(`→ submitted ${t.key} for WhatsApp approval (${t.category})`);
    } catch (e) {
      reason = e.message;
    }
  }
  if (envSid && envSid !== content.sid) reason = `${reason} env ${t.envVar} has a different SID (${envSid})`.trim();
  envLines.push(`${t.envVar}=${content.sid}`);
  summary.push([t.key, status, reason]);
  saved.push({ t, sid: content.sid, status, reason });
}

// Save SIDs to the database too, so the backend uses each one as soon as it is
// approved, with no Render change. Needs the Supabase settings in .env.
let dbSaved = false;
if (saved.length) {
  try {
    const { saveTemplateRow } = await import('../../services/whatsappTemplateSids.js');
    const now = new Date().toISOString();
    for (const { t, sid, status, reason } of saved) {
      const s = String(status).toLowerCase();
      await saveTemplateRow(t.key, {
        content_sid: sid, approval_name: t.key, version: 1, category: t.category,
        approval_status: s, rejection_reason: reason || null, checked_at: now,
        ...(s === 'approved' ? { approved_at: now } : {}), updated_by: 'setupTemplates script',
      });
    }
    dbSaved = true;
  } catch (e) {
    console.warn(`\nCould not save SIDs to the database (${e.message}). Run sql/2026-12-20_whatsapp_templates.sql and check SUPABASE_* in .env.`);
  }
}

console.log('\nTemplate                         Status            Note');
for (const [k, s, r] of summary) console.log(`${k.padEnd(32)} ${String(s).padEnd(17)} ${r || ''}`);
if (envLines.length) {
  console.log(dbSaved
    ? '\nSaved to the database: the backend starts using each one once WhatsApp approves it (checked every 5 minutes).\nSetting them on Render is optional; a Render value takes priority:\n'
    : '\nAdd these to the backend environment on Render (only once each is "approved"):\n');
  console.log(envLines.join('\n'));
}
