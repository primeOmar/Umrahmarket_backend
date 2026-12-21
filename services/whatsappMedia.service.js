// services/whatsappMedia.service.js
// Images for WhatsApp image-card templates, uploaded from the broadcast form.
//
// WhatsApp fixes only the image HOST when it approves a card template
// (WHATSAPP_MEDIA_BASE_URL, default CLOUDFLARE_R2_PUBLIC_URL); the path after
// it is variable {{1}}, so each send can use a new picture. Uploads are
// converted to JPEG (max 1600 px wide, under 5 MB, as WhatsApp requires),
// stored publicly in R2 under whatsapp/, and returned as that path.
import crypto from 'crypto';
import sharp from 'sharp';
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';
import { fileTypeFromBuffer } from 'file-type';
import logger from '../config/logger.js';

export const WHATSAPP_IMAGE_MIMES = ['image/jpeg', 'image/png', 'image/webp'];
export const UPLOAD_MAX_BYTES = 15 * 1024 * 1024;
const WHATSAPP_MAX_BYTES = 5 * 1024 * 1024;

export class MediaError extends Error {
  constructor(message, status = 400) { super(message); this.status = status; }
}

const trim = (u) => String(u || '').replace(/\/+$/, '');
const r2Public = () => trim(process.env.CLOUDFLARE_R2_PUBLIC_URL);
export const mediaBaseUrl = () => trim(process.env.WHATSAPP_MEDIA_BASE_URL) || r2Public();

let client = null;
const r2 = () => {
  client ||= new S3Client({
    region: 'auto',
    endpoint: `https://${process.env.CLOUDFLARE_ACCOUNT_ID}.r2.cloudflarestorage.com`,
    credentials: {
      accessKeyId: process.env.CLOUDFLARE_R2_ACCESS_KEY_ID,
      secretAccessKey: process.env.CLOUDFLARE_R2_SECRET_ACCESS_KEY,
    },
  });
  return client;
};

/** Convert any accepted image to a JPEG WhatsApp will take. */
export async function toWhatsAppJpeg(buffer) {
  const detected = await fileTypeFromBuffer(buffer);
  if (!detected || !WHATSAPP_IMAGE_MIMES.includes(detected.mime)) {
    throw new MediaError('Only JPG, PNG or WebP images are allowed.');
  }
  let out;
  for (const quality of [85, 75, 65, 55]) {
    out = await sharp(buffer).rotate()
      .resize({ width: 1600, height: 1600, fit: 'inside', withoutEnlargement: true })
      .flatten({ background: '#ffffff' })
      .jpeg({ quality, mozjpeg: true })
      .toBuffer();
    if (out.length < WHATSAPP_MAX_BYTES) break;
  }
  if (out.length >= WHATSAPP_MAX_BYTES) throw new MediaError('Image is still over 5 MB after compression. Use a smaller picture.');
  const { width, height } = await sharp(out).metadata();
  return { buffer: out, width, height };
}

/**
 * Store a WhatsApp image in R2. Returns { path, url } where path is what goes
 * in the template's image variable.
 */
export async function uploadWhatsAppImage(buffer, { by = null } = {}) {
  const base = mediaBaseUrl();
  const bucket = process.env.CLOUDFLARE_R2_BUCKET_NAME;
  if (!bucket || !r2Public()) throw new MediaError('R2 is not configured (CLOUDFLARE_R2_BUCKET_NAME, CLOUDFLARE_R2_PUBLIC_URL).', 503);
  if (base !== r2Public()) {
    throw new MediaError(`WHATSAPP_MEDIA_BASE_URL (${base}) must be your R2 public URL (${r2Public()}) for uploads to work. Remove it or set it to the same value.`, 503);
  }
  const img = await toWhatsAppJpeg(buffer);
  const month = new Date().toISOString().slice(0, 7);
  const path = `whatsapp/${month}/${Date.now()}-${crypto.randomBytes(6).toString('hex')}.jpg`;
  await r2().send(new PutObjectCommand({
    Bucket: bucket, Key: path, Body: img.buffer, ContentType: 'image/jpeg',
    CacheControl: 'public, max-age=31536000, immutable',
  }));
  logger.info('[whatsappMedia] image uploaded', { path, bytes: img.buffer.length, by });
  return { path, url: `${base}/${path}`, width: img.width, height: img.height, bytes: img.buffer.length };
}
