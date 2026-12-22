// Finds payment and contact details inside photos and blurs them for good.
//
// The original pixels are thrown away (shrunk to a few blocks, then blurred), so nothing can be
// recovered, zoomed or inspected. It fails closed: a photo that cannot be checked is not published.
//
// OCR runs on this server from assets/ocr. No photo is sent to another company.
import sharp from 'sharp';
import { createWorker } from 'tesseract.js';
import { fileURLToPath } from 'node:url';
import logger from '../config/logger.js';
import { posterLineIsSensitive } from './contactRedaction.service.js';

const LANG_DIR = fileURLToPath(new URL('../assets/ocr', import.meta.url));
const MAX_PIXELS = 40_000_000;
const OCR_LONG_EDGE = 2100;
const OCR_TIMEOUT_MS = 60_000;
const IDLE_MS = 120_000;
const STOP_TIMEOUT_MS = 5_000;
const MAX_ROUNDS = 4;

// Gold or red lettering vanishes in plain grey, so single colour channels are read as well.
const PASSES = [
  { mode: '11', channel: null },
  { mode: '11', channel: 2 },
  { mode: '11', channel: 0 },
  { mode: '3', channel: null },
];

export class PhotoCheckError extends Error {
  constructor(status, message) {
    super(message);
    this.name = 'PhotoCheckError';
    this.status = status;
  }
}

const unreadable = () => new PhotoCheckError(400, 'This photo could not be read. Upload a JPG, PNG or WebP.');
const unavailable = () => new PhotoCheckError(503, 'Photos cannot be checked right now, so nothing was published. Please try again shortly.');

let workerPromise = null;
let idleTimer = null;
let queue = Promise.resolve();

async function stopWorker() {
  const current = workerPromise;
  workerPromise = null;
  if (!current) return;
  // Bounded: an engine that hung while starting or stopping must not hang the upload too.
  let timer;
  await Promise.race([
    current.then((worker) => worker.terminate()).catch(() => {}),
    new Promise((resolve) => {
      timer = setTimeout(resolve, STOP_TIMEOUT_MS);
    }),
  ]);
  clearTimeout(timer);
}

function getWorker() {
  workerPromise ??= createWorker('eng', 1, {
    langPath: LANG_DIR,
    gzip: true,
    cacheMethod: 'none',
    errorHandler: (error) => logger.error('Photo OCR worker error', { error: String(error) }),
  }).catch((error) => {
    workerPromise = null;
    throw error;
  });
  return workerPromise;
}

async function withTimeout(promise) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('OCR timed out')), OCR_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** One photo at a time: the worker is shared and the server's memory is small. */
function inTurn(task) {
  const result = queue.then(async () => {
    clearTimeout(idleTimer);
    try {
      return await task();
    } finally {
      idleTimer = setTimeout(stopWorker, IDLE_MS);
      idleTimer.unref?.();
    }
  });
  queue = result.catch(() => {});
  return result;
}

async function findSensitiveLines(pixels, width, height) {
  const scale = Math.min(3, OCR_LONG_EDGE / Math.max(width, height));
  const ocrWidth = Math.max(32, Math.round(width * scale));
  const toPhoto = width / ocrWidth;
  const found = [];

  for (const { mode, channel } of PASSES) {
    // Mid grey behind transparent logos, so both black and white lettering can be read.
    let view = sharp(pixels).flatten({ background: '#808080' }).resize({ width: ocrWidth });
    view = channel === null ? view.greyscale() : view.extractChannel(channel);
    const input = await view.png().toBuffer();

    const worker = await withTimeout(getWorker());
    await worker.setParameters({ tessedit_pageseg_mode: mode });
    const { data } = await withTimeout(worker.recognize(input, {}, { blocks: true, text: true }));

    for (const block of data.blocks ?? []) {
      for (const paragraph of block.paragraphs) {
        for (const line of paragraph.lines) {
          if (!posterLineIsSensitive(line.text, line.confidence)) continue;
          found.push({
            left: line.bbox.x0 * toPhoto,
            top: line.bbox.y0 * toPhoto,
            right: line.bbox.x1 * toPhoto,
            bottom: line.bbox.y1 * toPhoto,
          });
        }
      }
    }
  }
  return found;
}

/**
 * Contact strips sit at the top or bottom of a flyer, with icons, labels and bank logos that OCR
 * misses, so there the whole strip goes. In the middle, only the line and its surroundings.
 */
export function regionsToBlur(lines, width, height) {
  const middle = (line) => (line.top + line.bottom) / 2;
  const lineHeight = (line) => Math.max(8, line.bottom - line.top);
  const lower = lines.filter((line) => middle(line) >= height * 0.72);
  const upper = lines.filter((line) => middle(line) <= height * 0.2);
  const rest = lines.filter((line) => !lower.includes(line) && !upper.includes(line));
  const boxes = [];

  if (lower.length) {
    const heights = lower.map(lineHeight).sort((a, b) => a - b);
    const typical = heights[Math.floor((heights.length - 1) / 2)];
    // An icon can stretch one OCR box upwards; it must not swallow the trip details above.
    const inkTop = (line) => Math.max(line.top, line.bottom - typical * 1.7);
    boxes.push({
      left: 0,
      right: width,
      top: Math.min(...lower.map(inkTop)) - typical * 0.5,
      // Two or more details make a contact footer: take it down to the edge.
      bottom: lower.length > 1 ? height : lower[0].bottom + lineHeight(lower[0]),
    });
  }
  if (upper.length) {
    boxes.push({
      left: 0,
      right: width,
      top: Math.min(...upper.map((line) => line.top - lineHeight(line) * 0.6)),
      bottom: Math.max(...upper.map((line) => line.bottom + lineHeight(line) * 0.6)),
    });
  }
  for (const line of rest) {
    const h = lineHeight(line);
    boxes.push({ left: line.left - h * 3, right: line.right + h * 3, top: line.top - h * 0.6, bottom: line.bottom + h * 0.6 });
  }

  return boxes
    .map((box) => {
      const left = Math.max(0, Math.floor(box.left));
      const top = Math.max(0, Math.floor(box.top));
      return {
        left,
        top,
        width: Math.min(width, Math.ceil(box.right)) - left,
        height: Math.min(height, Math.ceil(box.bottom)) - top,
      };
    })
    .filter((box) => box.width >= 2 && box.height >= 2);
}

async function blur(pixels, regions, photoHeight) {
  const patches = [];
  for (const region of regions) {
    // Blocks larger than a character leave no shapes to recover.
    const block = Math.max(32, Math.round(photoHeight * 0.035));
    const tiny = await sharp(pixels)
      .extract(region)
      .resize({
        width: Math.max(1, Math.round(region.width / block)),
        height: Math.max(1, Math.round(region.height / block)),
        fit: 'fill',
        kernel: 'cubic',
      })
      .png()
      .toBuffer();
    const input = await sharp(tiny)
      .resize({ width: region.width, height: region.height, fit: 'fill', kernel: 'cubic' })
      .blur(6)
      .png()
      .toBuffer();
    patches.push({ input, left: region.left, top: region.top });
  }
  return sharp(pixels).composite(patches).png().toBuffer();
}

/**
 * @returns {Promise<{buffer: Buffer, mime: string, ext: string, redacted: boolean}>}
 * Always re-encoded, which also drops metadata (GPS, author and comment fields).
 */
export async function redactPhoto(input, { transparent = false } = {}) {
  let pixels;
  let width;
  let height;
  try {
    let image = sharp(input, { limitInputPixels: MAX_PIXELS }).rotate();
    if (!transparent) image = image.flatten({ background: '#ffffff' });
    const { data, info } = await image
      .resize({ width: 2400, height: 2400, fit: 'inside', withoutEnlargement: true })
      .png()
      .toBuffer({ resolveWithObject: true });
    pixels = data;
    ({ width, height } = info);
  } catch {
    throw unreadable();
  }

  // Too small to hold readable text, and Tesseract rejects it.
  const readable = width >= 24 && height >= 24;

  let redacted = false;
  if (readable) {
    try {
      await inTurn(async () => {
        for (let round = 0; round < MAX_ROUNDS; round += 1) {
          const lines = await findSensitiveLines(pixels, width, height);
          if (!lines.length) return;
          // Blur, then read again: the photo passes only when a full read finds nothing.
          pixels = await blur(pixels, regionsToBlur(lines, width, height), height);
          redacted = true;
        }
        if ((await findSensitiveLines(pixels, width, height)).length) {
          throw new PhotoCheckError(422, 'This photo has contact or payment details we could not hide. Please upload it without them.');
        }
      });
    } catch (error) {
      if (error instanceof PhotoCheckError) throw error;
      logger.error('Photo check failed', { error: error?.message });
      await stopWorker();
      throw unavailable();
    }
  }

  return transparent
    ? { buffer: pixels, mime: 'image/png', ext: '.png', redacted }
    : { buffer: await sharp(pixels).jpeg({ quality: 86 }).toBuffer(), mime: 'image/jpeg', ext: '.jpg', redacted };
}

/** For scripts and tests, so the process can exit. */
export async function closePhotoChecker() {
  clearTimeout(idleTimer);
  await stopWorker();
}
