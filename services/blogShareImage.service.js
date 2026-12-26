/**
 * The photo WhatsApp, Facebook and X show when a blog post is shared.
 * WhatsApp ignores heavy photos and shrinks tall ones, so every cover becomes a
 * light 1200×630 JPEG. The whole cover is kept: the space beside it is filled
 * with a blurred copy, so posters never lose their words.
 */
import sharp from 'sharp';

export const WIDTH = 1200;
export const HEIGHT = 630;
const MAX_BYTES = 280 * 1024;
const MAX_SOURCE = 25 * 1024 * 1024;

export async function makeShareImage(source) {
  // Turned upright and made small first, so big photos stay cheap; see-through parts become white.
  const small = await sharp(source).rotate().resize(2400, 2400, { fit: 'inside', withoutEnlargement: true })
    .flatten({ background: '#ffffff' }).jpeg({ quality: 95 }).toBuffer();
  const [back, front] = await Promise.all([
    sharp(small).resize(WIDTH, HEIGHT, { fit: 'cover' }).blur(30).modulate({ brightness: 0.8 }).toBuffer(),
    sharp(small).resize(WIDTH, HEIGHT, { fit: 'inside' }).toBuffer(),
  ]);
  const card = await sharp(back).composite([{ input: front, gravity: 'centre' }]).png({ compressionLevel: 1 }).toBuffer();
  let out;
  for (const quality of [84, 74, 62, 50, 38]) {
    out = await sharp(card).jpeg({ quality, mozjpeg: true }).toBuffer();
    if (out.length <= MAX_BYTES) break;
  }
  return out;
}

async function download(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(10_000), redirect: 'error' });
  if (!res.ok || Number(res.headers.get('content-length')) > MAX_SOURCE) throw new Error(`Cover could not be loaded (${res.status})`);
  const body = Buffer.from(await res.arrayBuffer());
  if (body.length > MAX_SOURCE) throw new Error('Cover is too large');
  return body;
}

// The last few photos, so a post shared in many groups is drawn once.
const recent = new Map();
/** Only covers in our own storage are loaded; null for anything else. */
export function shareImageFor(url) {
  const own = process.env.CLOUDFLARE_R2_PUBLIC_URL?.replace(/\/$/, '');
  if (!own || !url?.startsWith(`${own}/`)) return Promise.resolve(null);
  if (!recent.has(url)) {
    if (recent.size >= 30) recent.delete(recent.keys().next().value);
    const job = download(url).then(makeShareImage);
    recent.set(url, job);
    job.catch(() => recent.delete(url));
  }
  return recent.get(url);
}
