// Cleans package photos that were uploaded before redaction existed.
//
//   node scripts/redact-existing-photos.mjs                          preview: writes nothing online
//   node scripts/redact-existing-photos.mjs --apply                  upload clean copies, repoint packages
//   node scripts/redact-existing-photos.mjs --delete-originals FILE  erase the originals after checking
//
// Look through the preview before --apply. Until --delete-originals has run, anyone who already
// has an original link can still open the unblurred file.
import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DeleteObjectsCommand, PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { supabaseAdmin } from '../config/supabase.js';
import { closePhotoChecker, redactPhoto } from '../services/photoRedaction.service.js';

const PUBLIC_URL = process.env.CLOUDFLARE_R2_PUBLIC_URL;
const BUCKET = process.env.CLOUDFLARE_R2_BUCKET_NAME;
const PACKAGE_KEY = /^packages\/([\w-]+)\/[\w-]+\.(jpe?g|png|webp)$/i;

const R2 = new S3Client({
  region: 'auto',
  endpoint: `https://${process.env.CLOUDFLARE_ACCOUNT_ID}.r2.cloudflarestorage.com`,
  credentials: {
    accessKeyId: process.env.CLOUDFLARE_R2_ACCESS_KEY_ID,
    secretAccessKey: process.env.CLOUDFLARE_R2_SECRET_ACCESS_KEY,
  },
});

const keyOf = (url) =>
  typeof url === 'string' && url.startsWith(`${PUBLIC_URL}/`) ? url.slice(PUBLIC_URL.length + 1) : null;

async function allPackages() {
  const out = [];
  for (let from = 0; ; from += 500) {
    const { data, error } = await supabaseAdmin
      .from('packages')
      .select('id, image_urls')
      .order('id', { ascending: true })
      .range(from, from + 499);
    if (error) throw new Error(error.message);
    out.push(...data);
    if (data.length < 500) return out;
  }
}

async function redactExisting(apply) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const dir = path.resolve(`redaction-${apply ? 'applied' : 'preview'}-${stamp}`);
  fs.mkdirSync(dir);

  const packages = await allPackages();
  const urls = [...new Set(packages.flatMap((p) => p.image_urls ?? []))];
  const replaced = new Map();
  const attention = [];

  for (const url of urls) {
    const key = keyOf(url);
    const owner = key?.match(PACKAGE_KEY)?.[1];
    if (!owner) {
      attention.push({ url, reason: 'not a stored package photo: check it by hand' });
      continue;
    }
    try {
      const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(60_000) });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const photo = await redactPhoto(Buffer.from(await response.arrayBuffer()));
      if (!photo.redacted) continue;

      fs.writeFileSync(path.join(dir, `${path.parse(key).name}.jpg`), photo.buffer);
      let next = null;
      if (apply) {
        const newKey = `packages/${owner}/${Date.now()}-${crypto.randomBytes(16).toString('hex')}${photo.ext}`;
        await R2.send(new PutObjectCommand({ Bucket: BUCKET, Key: newKey, Body: photo.buffer, ContentType: photo.mime }));
        next = `${PUBLIC_URL}/${newKey}`;
      }
      replaced.set(url, next);
    } catch (error) {
      attention.push({ url, reason: error.message });
    }
  }

  const affected = packages.filter((p) => (p.image_urls ?? []).some((url) => replaced.has(url)));
  const report = path.join(dir, 'report.json');
  // Saved before any row changes: this is also the rollback record.
  fs.writeFileSync(report, JSON.stringify({
    photosRead: urls.length,
    replaced: Object.fromEntries(replaced),
    before: affected,
    attention,
  }, null, 2));

  if (apply) {
    for (const pkg of affected) {
      const { data: current, error: readError } = await supabaseAdmin
        .from('packages').select('image_urls').eq('id', pkg.id).single();
      if (readError) throw new Error(readError.message);
      const image_urls = (current.image_urls ?? []).map((url) => replaced.get(url) ?? url);
      const { error } = await supabaseAdmin.from('packages').update({ image_urls }).eq('id', pkg.id);
      if (error) throw new Error(error.message);
    }
  }

  console.log(`${apply ? 'APPLIED' : 'PREVIEW'}: ${urls.length} photos read, ${replaced.size} with details to hide, ${affected.length} packages, ${attention.length} need a person.`);
  console.log(`Report: ${report}`);
}

async function deleteOriginals(file) {
  const { replaced } = JSON.parse(fs.readFileSync(file, 'utf8'));
  const inUse = new Set((await allPackages()).flatMap((p) => p.image_urls ?? []));
  const keys = Object.entries(replaced)
    .filter(([old, next]) => next && !inUse.has(old))
    .map(([old]) => keyOf(old))
    .filter((key) => PACKAGE_KEY.test(key ?? ''));

  for (let i = 0; i < keys.length; i += 1000) {
    const result = await R2.send(new DeleteObjectsCommand({
      Bucket: BUCKET,
      Delete: { Objects: keys.slice(i, i + 1000).map((Key) => ({ Key })), Quiet: true },
    }));
    if (result.Errors?.length) throw new Error(`${result.Errors.length} originals could not be deleted`);
  }
  console.log(`Deleted ${keys.length} originals.`);
}

const args = process.argv.slice(2);
try {
  if (!PUBLIC_URL) throw new Error('CLOUDFLARE_R2_PUBLIC_URL is not set.');
  if (args.length === 0) await redactExisting(false);
  else if (args.length === 1 && args[0] === '--apply') await redactExisting(true);
  else if (args.length === 2 && args[0] === '--delete-originals') await deleteOriginals(args[1]);
  else throw new Error('Unknown option. See the top of this file.');
} catch (error) {
  console.error(`Stopped: ${error.message}`);
  process.exitCode = 1;
}
await closePhotoChecker();
