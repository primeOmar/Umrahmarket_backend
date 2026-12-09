/**
 * One-off backfill: blur contact / payment details in package photos that
 * were uploaded BEFORE automatic redaction existed (new uploads are cleaned
 * by uploadImagesToR2 already).
 *
 *   node redact-existing-package-images.js              # dry run: report only
 *   node redact-existing-package-images.js --apply      # replace affected photos
 *   node redact-existing-package-images.js --apply --package <uuid>
 *
 * For each affected photo (--apply):
 *   1. upload the cleaned image under a NEW key,
 *   2. swap the URL in packages.image_urls (only if the row still holds the old URL),
 *   3. delete the original object.
 * If step 2 fails the new object is removed and the original is left alone,
 * so a package never points at a missing image. Photos with nothing to blur
 * are not touched. Only our own R2 uploads (…/packages/…) are processed.
 *
 * Text: the same run also masks phone numbers, emails, websites and payment
 * numbers as "••••" in each package's name, description, highlights,
 * inclusions, exclusions and itinerary (as new saves already do).
 *   --text-only   skip photos      --photos-only   skip text
 *
 * Ramadan names: --ramadan-names renames existing Umrah packages that fall in
 * Ramadan to the new unique "Ramadan <year> Umrah — First/Middle/Last 10 Days …"
 * format (new and edited packages already get it). Opt-in, dry run first.
 *   node redact-existing-package-images.js --ramadan-names [--apply]
 * (with --ramadan-names only the renaming runs.)
 *
 * Needs the same env as the server (SUPABASE_*, CLOUDFLARE_R2_*). Run it
 * against production only after a dry run you have read.
 */
import { S3Client, GetObjectCommand, PutObjectCommand, DeleteObjectCommand } from '@aws-sdk/client-s3';
import crypto from 'crypto';
import { supabaseAdmin } from './config/supabase.js';
import { redactContactDetails, maskContactDetails, terminateRedactionWorker } from './lib/contactRedaction.js';
import { ramadanInfo } from './utils/ramadan.js';
import { ramadanPackageName, normaliseName, locationLabelFor } from './utils/packageNaming.js';

const APPLY = process.argv.includes('--apply');
const RAMADAN_NAMES = process.argv.includes('--ramadan-names');
const DO_TEXT = !RAMADAN_NAMES && !process.argv.includes('--photos-only');
const DO_PHOTOS = !RAMADAN_NAMES && !process.argv.includes('--text-only');

async function renameRamadanPackages() {
  let q = supabaseAdmin.from('packages')
    .select('id, name, type, location, cities, duration, available_from, available_to, created_by, makkah_hotel_name, makkah_hotel_rating, madinah_hotel_rating');
  if (onlyPackage) q = q.eq('id', onlyPackage);
  const { data, error } = await q;
  if (error) throw error;

  // Every name an agent uses, so renamed packages stay unique per agent.
  const { data: all, error: allErr } = await supabaseAdmin.from('packages').select('id, name, created_by');
  if (allErr) throw allErr;
  const namesByAgent = new Map();
  for (const p of all || []) {
    if (!namesByAgent.has(p.created_by)) namesByAgent.set(p.created_by, new Map());
    namesByAgent.get(p.created_by).set(p.id, normaliseName(p.name || ''));
  }

  let ramadanCount = 0, renamed = 0, failed = 0;
  for (const pkg of data || []) {
    if (pkg.type === 'hajj' || !pkg.available_from) continue;
    const ramadan = ramadanInfo(String(pkg.available_from).slice(0, 10), pkg.available_to ? String(pkg.available_to).slice(0, 10) : null, pkg.duration);
    if (!ramadan) continue;
    ramadanCount += 1;
    const agentNames = namesByAgent.get(pkg.created_by) || new Map();
    const taken = new Set([...agentNames].filter(([id]) => id !== pkg.id).map(([, n]) => n));
    const locationLabel = Array.isArray(pkg.cities) && pkg.cities.length > 0 && pkg.cities.some((c) => !['makkah', 'madinah', 'jeddah'].includes(c))
      ? pkg.cities.map((c) => c.split('_').map((s) => s.charAt(0).toUpperCase() + s.slice(1)).join(' ')).join(', ')
      : locationLabelFor(pkg.location);
    const stars = Math.max(Number(pkg.makkah_hotel_rating) || 0, Number(pkg.madinah_hotel_rating) || 0) || null;
    const name = ramadanPackageName({
      ramadan, duration: pkg.duration, departure: String(pkg.available_from).slice(0, 10), locationLabel, stars, hotel: pkg.makkah_hotel_name,
    }, taken);
    if (name === pkg.name) continue;
    console.log(`  ${pkg.id}\n    was: ${pkg.name}\n    now: ${name}`);
    if (!APPLY) continue;
    const { error: upErr } = await supabaseAdmin.from('packages').update({ name }).eq('id', pkg.id);
    if (upErr) { failed += 1; console.error(`    FAILED: ${upErr.message}`); continue; }
    agentNames.set(pkg.id, normaliseName(name));
    renamed += 1;
  }
  console.log('Ramadan names summary', { ramadanPackages: ramadanCount, renamed, failed });
}

/** Mask contact details in a package's public text. Returns only changed fields. */
function maskedTextFields(pkg) {
  const changed = {};
  for (const f of ['name', 'description']) {
    if (typeof pkg[f] === 'string') {
      const m = maskContactDetails(pkg[f]);
      if (m !== pkg[f]) changed[f] = m;
    }
  }
  for (const f of ['highlights', 'inclusions', 'exclusions']) {
    if (Array.isArray(pkg[f])) {
      const m = pkg[f].map((t) => maskContactDetails(t));
      if (m.some((v, i) => v !== pkg[f][i])) changed[f] = m;
    }
  }
  if (Array.isArray(pkg.itinerary)) {
    let dirty = false;
    const m = pkg.itinerary.map((d) => {
      if (!d || typeof d !== 'object') return d;
      const title = maskContactDetails(d.title);
      const activities = Array.isArray(d.activities) ? d.activities.map((a) => maskContactDetails(a)) : d.activities;
      if (title !== d.title || (Array.isArray(activities) && activities.some((a, i) => a !== d.activities[i]))) dirty = true;
      return { ...d, title, activities };
    });
    if (dirty) changed.itinerary = m;
  }
  return changed;
}

async function maskExistingText() {
  let q = supabaseAdmin.from('packages').select('id, name, description, highlights, inclusions, exclusions, itinerary');
  if (onlyPackage) q = q.eq('id', onlyPackage);
  const { data, error } = await q;
  if (error) throw error;
  let affected = 0, updated = 0, failed = 0;
  for (const pkg of data || []) {
    const changed = maskedTextFields(pkg);
    if (!Object.keys(changed).length) continue;
    affected += 1;
    console.log(`  text ${pkg.id} "${pkg.name}": ${Object.keys(changed).join(', ')}`);
    if (changed.description) console.log(`    → ${changed.description.slice(0, 160).replace(/\n/g, ' ')}`);
    if (!APPLY) continue;
    const { error: upErr } = await supabaseAdmin.from('packages').update(changed).eq('id', pkg.id);
    if (upErr) { failed += 1; console.error(`    FAILED: ${upErr.message}`); } else updated += 1;
  }
  console.log('Text summary', { packages: data?.length ?? 0, affected, updated, failed });
}
const onlyPackage = (() => { const i = process.argv.indexOf('--package'); return i > -1 ? process.argv[i + 1] : null; })();

const BUCKET = process.env.CLOUDFLARE_R2_BUCKET_NAME;
const PUBLIC_URL = process.env.CLOUDFLARE_R2_PUBLIC_URL;
if (!BUCKET || !PUBLIC_URL) { console.error('CLOUDFLARE_R2_BUCKET_NAME and CLOUDFLARE_R2_PUBLIC_URL are required'); process.exit(1); }
const PREFIX = `${PUBLIC_URL}/packages/`;

const R2 = new S3Client({
  region: 'auto',
  endpoint: `https://${process.env.CLOUDFLARE_ACCOUNT_ID}.r2.cloudflarestorage.com`,
  credentials: {
    accessKeyId: process.env.CLOUDFLARE_R2_ACCESS_KEY_ID,
    secretAccessKey: process.env.CLOUDFLARE_R2_SECRET_ACCESS_KEY,
  },
});

const MIME_BY_EXT = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp' };

async function download(key) {
  const obj = await R2.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
  const chunks = [];
  for await (const c of obj.Body) chunks.push(c);
  return { buffer: Buffer.concat(chunks), mime: obj.ContentType };
}

async function maskExistingPhotos() {
  let q = supabaseAdmin.from('packages').select('id, name, created_by, image_urls').not('image_urls', 'is', null);
  if (onlyPackage) q = q.eq('id', onlyPackage);
  const { data: packages, error } = await q;
  if (error) throw error;

  const stats = { packages: 0, photos: 0, affected: 0, replaced: 0, failed: 0 };
  console.log(`${APPLY ? 'APPLY' : 'DRY RUN'}: ${packages.length} package(s) with photos`);

  for (const pkg of packages) {
    const urls = Array.isArray(pkg.image_urls) ? pkg.image_urls : [];
    const ours = urls.filter((u) => typeof u === 'string' && u.startsWith(PREFIX));
    if (!ours.length) continue;
    stats.packages += 1;

    for (const url of ours) {
      stats.photos += 1;
      const key = url.slice(PUBLIC_URL.length + 1);
      try {
        const { buffer, mime: storedMime } = await download(key);
        const ext = (key.split('.').pop() || '').toLowerCase();
        const mime = MIME_BY_EXT[ext] || storedMime || 'image/jpeg';
        const cleaned = await redactContactDetails(buffer, mime);
        if (!cleaned.redactions.length) continue;

        stats.affected += 1;
        const types = [...new Set(cleaned.redactions.flatMap((r) => r.types))].join(', ');
        console.log(`  ${pkg.id} "${pkg.name}": ${cleaned.redactions.length} area(s) [${types}] in ${key}`);
        if (!APPLY) continue;

        const newKey = `packages/${pkg.created_by ?? 'anon'}/${Date.now()}-${crypto.randomBytes(16).toString('hex')}.${ext || 'jpg'}`;
        const newUrl = `${PUBLIC_URL}/${newKey}`;
        await R2.send(new PutObjectCommand({ Bucket: BUCKET, Key: newKey, Body: cleaned.buffer, ContentType: mime }));

        // Re-read so a concurrent agent edit is never overwritten.
        const { data: fresh } = await supabaseAdmin.from('packages').select('image_urls').eq('id', pkg.id).single();
        const current = Array.isArray(fresh?.image_urls) ? fresh.image_urls : [];
        if (!current.includes(url)) {
          await R2.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: newKey }));
          console.log('    skipped: package changed meanwhile');
          continue;
        }
        const { error: upErr } = await supabaseAdmin.from('packages')
          .update({ image_urls: current.map((u) => (u === url ? newUrl : u)) }).eq('id', pkg.id);
        if (upErr) {
          await R2.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: newKey }));
          throw upErr;
        }
        await R2.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: key }));
        stats.replaced += 1;
        console.log(`    replaced → ${newKey}`);
      } catch (err) {
        stats.failed += 1;
        console.error(`  FAILED ${pkg.id} ${key}: ${err.message}`);
      }
    }
  }

  console.log('\nSummary', stats);
  if (!APPLY && stats.affected) console.log('Re-run with --apply to replace the affected photos.');
}

async function main() {
  console.log(APPLY ? "APPLY mode" : "DRY RUN (nothing is changed; add --apply)");
  if (RAMADAN_NAMES) await renameRamadanPackages();
  if (DO_TEXT) await maskExistingText();
  if (DO_PHOTOS) await maskExistingPhotos();
}

main()
  .catch((err) => { console.error(err); process.exitCode = 1; })
  .finally(() => terminateRedactionWorker());
