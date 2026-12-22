/**
 * Contact-detail redaction for public package photos.
 *
 * Package photos are public. Agents sometimes upload posters/flyers that
 * carry a phone number, email, website, M-Pesa Paybill/Till or bank account,
 * which would let pilgrims (and scrapers) bypass the platform. Before a photo
 * is stored, this module:
 *
 *   1. normalises it (applies EXIF rotation, strips ALL metadata incl. GPS),
 *   2. OCRs it with Tesseract (word-level boxes, no external API),
 *   3. finds contact / payment details with the rules below,
 *   4. pixelates + blurs each match (irreversible), and
 *   5. returns the cleaned image. The original is never stored.
 *
 * What counts as contact / payment detail
 *   • emails, and words containing "@" or webmail names (gmail, yahoo, …)
 *   • URLs, bare domains (agency.co.ke, wa.me/…), social handles (@name)
 *   • phone-like digit runs with 9–15 digits (+254 712 345 678, 0712-345-678)
 *   • IBAN-shaped codes
 *   • on lines mentioning Paybill / Till No / Account / Bank / M-Pesa / Tel /
 *     WhatsApp / Email / Contact …: every run of ≥5 digits on that line and
 *     the next one (label above the value); after "Email:", "Call:", "WhatsApp:"
 *     and similar contact labels, the whole value.
 * Prices ("KES 250,000"), dates and durations stay visible.
 *
 * Limits (documented, not hidden): stylised/curved/very small text and text
 * that is only in an image of a QR code may not be read by OCR. Arabic-Indic
 * digits are not read (English model only).
 *
 * Concurrency: a small pool of lazily-created Tesseract workers
 * (PACKAGE_IMAGE_OCR_WORKERS, default 1), each serialised. A stuck
 * recognition is cut off after OCR_TIMEOUT_MS, the worker is recycled and the
 * call throws, so the caller can refuse the upload instead of publishing an
 * unchecked photo.
 *
 * Exports
 *   redactContactDetails(buffer, mime) → { buffer, mime, redactions, ocrMs }
 *   findSensitiveSpans(lineText)       → [{ start, end, type }]   (pure, tested)
 *   terminateRedactionWorker()
 */
import { createWorker } from 'tesseract.js';
import sharp from 'sharp';
import logger from '../config/logger.js';
import { ocrWorkerOptions } from './ocrOptions.js';

const OCR_TIMEOUT_MS = Number(process.env.PACKAGE_IMAGE_OCR_TIMEOUT_MS || 30_000);
const OCR_MIN_SIDE = 1000;   // upscale small images so small print is readable
const OCR_MAX_SIDE = 2000;   // and cap big ones to keep OCR time bounded

// ── Detection rules (pure) ──────────────────────────────────────────────────
// Every repeat is bounded: OCR text comes from agent-made images, so the
// patterns must not backtrack badly on crafted input (ReDoS).
const MAX_LINE = 500; // longer "lines" aren't real poster text → hide them whole
const RE = {
  email: /[A-Z0-9._%+-]{1,64}\s?@\s?[A-Z0-9-]{1,63}(?:\s?\.\s?[A-Z0-9-]{1,63}){1,5}/gi,
  url: /\b(?:https?:\/\/|www\.)\S{1,200}/gi,
  domain: /\b[a-z0-9][a-z0-9-]{1,62}\.(?:co\.ke|or\.ke|co\.uk|com|net|org|info|biz|travel|ke|co|io|me|sa|ae|uk|tz|ug)\b(?:\/\S{0,200})?/gi,
  handle: /(?:^|\s)@[A-Za-z0-9_.]{3,30}/g,
  phone: /(?:\+|\b)\d[\d\s().-]{6,30}\d\b/g,
  iban: /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}\b/g,
  digits5: /\d[\d\s-]{3,40}\d/g,
};
// Payment / contact labels: digit runs of ≥5 on this line or the next are hidden.
// ("till" only as "Till No / Till number / Till:" so "valid till 30 March" stays.)
const KEYWORD = /\b(?:acc(?:ount)?|a\/c|acct|paybill|pay\s?bill|till\s*(?:no\b|number|#|:)|buy\s?goods|bank|swift|iban|branch|m-?pesa|lipa|business\s?no|tel|telephone|phone|call|whats\s?app|contact|mobile|cell|email|e-mail|website)\b/i;
// Contact labels: everything after "Label:" is hidden, e.g. "Email: info at x dot com".
const CONTACT_LABEL = /\b(?:tel|telephone|phone|call|whats\s?app|contact|mobile|cell|email|e-mail|website|instagram|facebook|tiktok|twitter)\b[^:]{0,15}:/i;
// Payment labels only — used for typed text, where "call us about 2027 packages"
// must not hide numbers the way a poster's "Call: 0712…" line does.
const PAYMENT_KEYWORD = /\b(?:acc(?:ount)?|a\/c|acct|paybill|pay\s?bill|till\s*(?:no\b|number|#|:)|buy\s?goods|bank|swift|iban|branch|m-?pesa|lipa|business\s?no)\b/i;
const WEBMAIL = /\b(?:gmail|yahoo|hotmail|icloud|ymail|protonmail)\b/i;
const digitCount = (s) => (s.match(/\d/g) || []).length;

/**
 * Character spans in one line that must be hidden.
 * @param {string} text  line text
 * @param {{ keywordAbove?: boolean, mode?: 'ocr'|'text' }} ctx
 *   keywordAbove: previous line had a payment/contact keyword.
 *   mode 'text': typed text (package description etc.) — no overlong-line
 *   rule (callers cap length), only payment words unlock digit runs, and a
 *   "Label:" hides at most the rest of that sentence.
 */
export function findSensitiveSpans(text, { keywordAbove = false, mode = 'ocr' } = {}) {
  const isText = mode === 'text';
  if (!isText && text.length > MAX_LINE) return [{ start: 0, end: text.length, type: 'overlong_line' }];
  const spans = [];
  const add = (re, type, keep = () => true) => {
    for (const m of text.matchAll(re)) if (keep(m[0])) spans.push({ start: m.index, end: m.index + m[0].length, type });
  };

  add(RE.email, 'email');
  add(RE.url, 'url');
  add(RE.domain, 'website');
  add(RE.handle, 'handle');
  add(RE.iban, 'bank_account', (s) => digitCount(s) >= 8);
  add(RE.phone, 'phone', (s) => { const n = digitCount(s); return n >= 9 && n <= 15; });

  // Words that look like a garbled email.
  for (const m of text.matchAll(/\S+/g)) {
    if (/[A-Za-z0-9]{2}@|@[A-Za-z0-9]{2}/.test(m[0]) || WEBMAIL.test(m[0])) spans.push({ start: m.index, end: m.index + m[0].length, type: 'email' });
  }

  const kw = (isText ? PAYMENT_KEYWORD : KEYWORD).exec(text);
  if (kw || keywordAbove) {
    add(RE.digits5, 'account_number', (s) => digitCount(s) >= 5);
  }
  const label = CONTACT_LABEL.exec(text);
  if (label) {
    // "Email: info", "Call / WhatsApp: …" → hide the value after the colon.
    const colon = label.index + label[0].length;
    let end = text.length;
    if (isText) {
      const stop = text.slice(colon).search(/[.!?;](?:\s|$)/);
      end = Math.min(stop === -1 ? text.length : colon + stop, colon + 60);
    }
    if (colon < end && text.slice(colon, end).trim()) spans.push({ start: colon, end, type: 'labelled_value' });
  }
  return spans;
}

export const lineHasKeyword = (text, mode = 'ocr') => (mode === 'text' ? PAYMENT_KEYWORD : KEYWORD).test(text);

/**
 * Hide contact / payment details in agent-typed public text (package name,
 * description, highlights, …). Each detail becomes "••••"; everything else
 * is left exactly as typed. Non-strings are returned unchanged.
 */
export function maskContactDetails(value) {
  if (typeof value !== 'string' || !value) return value;
  let keywordAbove = false;
  return value.split('\n').map((line) => {
    const spans = findSensitiveSpans(line, { keywordAbove, mode: 'text' })
      .map((s) => {
        // Don't eat the space before "@handle" etc.
        let { start } = s;
        while (start < s.end && /\s/.test(line[start])) start += 1;
        return { start, end: s.end };
      })
      .filter((s) => s.end > s.start)
      .sort((a, b) => a.start - b.start);
    keywordAbove = lineHasKeyword(line, 'text');
    if (!spans.length) return line;
    let out = '';
    let pos = 0;
    for (const s of spans) {
      if (s.end <= pos) continue;
      const start = Math.max(s.start, pos);
      out += line.slice(pos, start) + '••••';
      pos = s.end;
    }
    return out + line.slice(pos);
  }).join('\n');
}

// ── Worker pool (lazy; each worker serialised) ──────────────────────────────
// PACKAGE_IMAGE_OCR_WORKERS (default 1, max 4): more workers scan a set of
// photos in parallel at ~100 MB RAM each. Size it to the instance's CPUs.
const POOL_SIZE = Math.min(4, Math.max(1, Number(process.env.PACKAGE_IMAGE_OCR_WORKERS || 1)));
const pool = Array.from({ length: POOL_SIZE }, () => ({ worker: null, queue: Promise.resolve(), pending: 0 }));

function getWorker(slot) {
  if (!slot.worker) {
    slot.worker = (async () => {
      const w = await createWorker('eng', 1, ocrWorkerOptions('photo redaction'));
      // Sparse text: posters/flyers have scattered text, not paragraphs.
      // Same detections as auto mode in testing, ~30% faster.
      await w.setParameters({ tessedit_pageseg_mode: '11' });
      return w;
    })().catch((err) => { slot.worker = null; throw err; });
  }
  return slot.worker;
}

async function recycle(slot) {
  const p = slot.worker;
  slot.worker = null;
  if (p) { try { await (await p).terminate(); } catch { /* already gone */ } }
}

export async function terminateRedactionWorker() {
  await Promise.all(pool.map(recycle));
}

async function ocrWords(buffer) {
  const slot = pool.reduce((a, b) => (b.pending < a.pending ? b : a));
  slot.pending += 1;
  const job = async () => {
    const worker = await getWorker(slot);
    let timer;
    try {
      const { data } = await Promise.race([
        worker.recognize(buffer, {}, { blocks: true, text: false }),
        new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('OCR timed out')), OCR_TIMEOUT_MS); }),
      ]);
      return data;
    } catch (err) {
      await recycle(slot); // a stuck/broken worker is replaced on next use
      throw err;
    } finally {
      clearTimeout(timer);
    }
  };
  const run = slot.queue.then(job, job);
  slot.queue = run.catch(() => {});
  try { return await run; } finally { slot.pending -= 1; }
}

// ── Pipeline ────────────────────────────────────────────────────────────────
function linesOf(data) {
  const lines = [];
  for (const block of data?.blocks || []) {
    for (const para of block.paragraphs || []) {
      for (const line of para.lines || []) {
        const words = (line.words || []).filter((w) => w.text && w.text.trim());
        if (words.length) lines.push(words);
      }
    }
  }
  return lines;
}

/** Word boxes (in OCR-image pixels) that overlap a sensitive span. */
function sensitiveBoxes(data) {
  const out = [];
  let keywordAbove = false;
  for (const words of linesOf(data)) {
    let text = '';
    const offsets = words.map((w) => {
      const start = text.length ? text.length + 1 : 0;
      text = text ? `${text} ${w.text.trim()}` : w.text.trim();
      return { start, end: text.length, w };
    });
    const spans = findSensitiveSpans(text, { keywordAbove });
    keywordAbove = lineHasKeyword(text);
    for (const s of spans) {
      for (const o of offsets) {
        if (o.start < s.end && o.end > s.start) out.push({ type: s.type, bbox: o.w.bbox });
      }
    }
  }
  return out;
}

const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));

function toImageRegions(boxes, scale, width, height) {
  const regions = boxes.map(({ type, bbox }) => {
    const h = (bbox.y1 - bbox.y0) / scale;
    const pad = Math.max(4, Math.round(h * 0.35));
    const left = clamp(Math.floor(bbox.x0 / scale) - pad, 0, width - 1);
    const top = clamp(Math.floor(bbox.y0 / scale) - pad, 0, height - 1);
    const right = clamp(Math.ceil(bbox.x1 / scale) + pad, left + 1, width);
    const bottom = clamp(Math.ceil(bbox.y1 / scale) + pad, top + 1, height);
    return { type, left, top, width: right - left, height: bottom - top };
  });
  // Merge overlapping boxes so each area is pixelated once.
  const merged = [];
  for (const r of regions.sort((a, b) => a.top - b.top || a.left - b.left)) {
    const m = merged.find((x) => r.left < x.left + x.width && r.left + r.width > x.left && r.top < x.top + x.height && r.top + r.height > x.top);
    if (m) {
      const right = Math.max(m.left + m.width, r.left + r.width);
      const bottom = Math.max(m.top + m.height, r.top + r.height);
      m.left = Math.min(m.left, r.left); m.top = Math.min(m.top, r.top);
      m.width = right - m.left; m.height = bottom - m.top;
      if (!m.types.includes(r.type)) m.types.push(r.type);
    } else merged.push({ ...r, types: [r.type] });
  }
  return merged;
}

// Coarse pixelation (blocks ~40% of the text height, so no glyph survives)
// followed by a blur. sharp allows one resize per pipeline, hence the steps.
async function pixelate(base, region) {
  const block = Math.max(8, Math.round(region.height / 2.5));
  const small = await sharp(base)
    .extract({ left: region.left, top: region.top, width: region.width, height: region.height })
    .resize(Math.max(1, Math.ceil(region.width / block)), Math.max(1, Math.ceil(region.height / block)), { kernel: 'cubic' })
    .toBuffer();
  const blocky = await sharp(small).resize(region.width, region.height, { kernel: 'nearest' }).toBuffer();
  return sharp(blocky).blur(Math.max(2, block / 3)).toBuffer();
}

function encode(img, mime) {
  if (mime === 'image/png') return img.png({ compressionLevel: 9 });
  if (mime === 'image/webp') return img.webp({ quality: 90 });
  return img.jpeg({ quality: 90, mozjpeg: true });
}

/**
 * @param {Buffer} input  uploaded image (already MIME-verified)
 * @param {string} mime   image/jpeg | image/png | image/webp
 * @returns {Promise<{ buffer: Buffer, mime: string, redactions: Array<{types:string[],left:number,top:number,width:number,height:number}>, ocrMs: number }>}
 */
export async function redactContactDetails(input, mime) {
  // Apply EXIF rotation so OCR boxes and output pixels agree; drops metadata.
  const base = await sharp(input, { failOn: 'error' }).rotate().toBuffer();
  const { width, height } = await sharp(base).metadata();

  const longest = Math.max(width, height);
  const scale = longest < OCR_MIN_SIDE ? OCR_MIN_SIDE / longest : longest > OCR_MAX_SIDE ? OCR_MAX_SIDE / longest : 1;
  const ocrInput = await sharp(base)
    .resize(Math.round(width * scale), Math.round(height * scale))
    .grayscale().normalise().png().toBuffer();

  const t0 = Date.now();
  const data = await ocrWords(ocrInput);
  const ocrMs = Date.now() - t0;

  const regions = toImageRegions(sensitiveBoxes(data), scale, width, height);
  let img = sharp(base);
  if (regions.length) {
    const composites = await Promise.all(regions.map(async (r) => ({ input: await pixelate(base, r), left: r.left, top: r.top })));
    img = sharp(base).composite(composites);
  }
  const buffer = await encode(img, mime).toBuffer();
  if (regions.length) logger.info('Package image redacted', { regions: regions.length, types: [...new Set(regions.flatMap((r) => r.types))], ocrMs });
  return { buffer, mime, redactions: regions, ocrMs };
}
