import multer from 'multer';
import { PRIVATE_BUCKET } from '../../config/privateBucket.js';
import { S3Client, PutObjectCommand, DeleteObjectsCommand } from '@aws-sdk/client-s3';
import { fileTypeFromBuffer } from 'file-type';
import crypto from 'crypto';
import path from 'path';
import logger, { logFileUpload, logSuspiciousActivity } from '../../config/logger.js';
// Package photos use live's redactContactDetails below; office photos and
// logos (documents upload) still go through staging's redactPhoto.
import { PhotoCheckError, redactPhoto } from '../../services/photoRedaction.service.js';
import { redactContactDetails } from '../../lib/contactRedaction.js';

// Blur contact / payment details in public package photos. On by default;
// PACKAGE_IMAGE_REDACTION=off is an emergency switch only.
// What sharp/libvips say about a file that is not a readable image.
const UNREADABLE_IMAGE = /corrupt|premature end|Input buffer|unsupported image format|bad seek|not a known file format|VipsJpeg|pngload|webpload|heifload/i;
const PACKAGE_IMAGE_REDACTION = String(process.env.PACKAGE_IMAGE_REDACTION || 'on').toLowerCase() !== 'off';

/**
 * Cloudflare R2 Upload Middleware
 * Parses multipart form data, validates files, uploads to R2
 *
 * Exports:
 *  - parseFormData        — image uploads  (packages flow)
 *  - uploadImagesToR2     — image uploads  (packages flow)
 *  - deleteImagesFromR2   — image cleanup  (packages flow — delete/edit)
 *  - parseDocumentData    — document uploads (agent documents flow)
 *  - uploadDocumentsToR2  — document uploads (agent documents flow)
 */

// ─── R2 Client ────────────────────────────────────────────────────────────────
const R2 = new S3Client({
  region: 'auto',
  endpoint: `https://${process.env.CLOUDFLARE_ACCOUNT_ID}.r2.cloudflarestorage.com`,
  credentials: {
    accessKeyId:     process.env.CLOUDFLARE_R2_ACCESS_KEY_ID,
    secretAccessKey: process.env.CLOUDFLARE_R2_SECRET_ACCESS_KEY,
  },
});

const BUCKET     = process.env.CLOUDFLARE_R2_BUCKET_NAME;
const PUBLIC_URL = process.env.CLOUDFLARE_R2_PUBLIC_URL;

// ─── Allowed types ────────────────────────────────────────────────────────────
const IMAGE_MIMES    = ['image/jpeg', 'image/png', 'image/webp'];
const DOCUMENT_MIMES = ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'];

// Valid document field names (must match document_routes.js)
const DOCUMENT_KEYS  = ['incorporation', 'tourism', 'krapin', 'director_id', 'office_photo'];

// ─── Size limits ──────────────────────────────────────────────────────────────
const IMAGE_MAX_SIZE    = 10 * 1024 * 1024; // 10 MB
const DOCUMENT_MAX_SIZE =  5 * 1024 * 1024; //  5 MB
const MAX_FILES         = 10;

// =============================================================================
// IMAGE UPLOAD (existing — packages flow, unchanged)
// =============================================================================

const imageUpload = multer({
  storage: multer.memoryStorage(),
  fileFilter: (_req, file, cb) => {
    if (!IMAGE_MIMES.includes(file.mimetype)) {
      return cb(new Error(`Invalid file type: ${file.mimetype}. Allowed: jpeg, png, webp`), false);
    }
    cb(null, true);
  },
  limits: {
    fileSize: IMAGE_MAX_SIZE,
    files:    MAX_FILES,
    fields:   30,
    parts:    MAX_FILES + 30,
  },
});

// Step 1 — parse
export const parseFormData = (req, res, next) => {
  imageUpload.array('images', MAX_FILES)(req, res, (err) => {
    if (err instanceof multer.MulterError) {
      const msgs = {
        LIMIT_FILE_SIZE:       `File too large. Max ${IMAGE_MAX_SIZE / 1024 / 1024} MB per image.`,
        LIMIT_FILE_COUNT:      `Too many files. Max ${MAX_FILES} images.`,
        LIMIT_UNEXPECTED_FILE: 'Unexpected field name for file upload.',
      };
      return res.status(400).json({ success: false, error: msgs[err.code] || err.message });
    }
    if (err) return res.status(400).json({ success: false, error: err.message });
    next();
  });
};

const photoCheckFailed = (res, error) =>
  res.status(error.status).json({ success: false, error: error.message, message: error.message });

/**
 * Photos already stored that an agent may attach again (edit, duplicate, batch). Anything else
 * would publish a picture that was never checked, for example a flyer hosted elsewhere.
 */
export const keepableImageUrls = (urls, ownerId, alreadyOnPackage = []) => {
  const prefix = `${PUBLIC_URL}/packages/${ownerId}/`;
  return (urls || []).filter((url) =>
    typeof url === 'string' && (
      (alreadyOnPackage || []).includes(url) ||
      (!!PUBLIC_URL && url.startsWith(prefix) && /^[\w-]+\.(jpe?g|png|webp)$/i.test(url.slice(prefix.length)))
    ));
};

// Reading a photo takes seconds of CPU: agents only, one upload each at a time.
const checking = new Set();

// Step 2 — check, redact and upload images to R2 under packages/
export const uploadImagesToR2 = async (req, res, next) => {
  let claimed = false;
  try {
    const files = req.files ?? [];
    if (files.length === 0) { req.imageUrls = []; req.imageRedactions = []; return next(); }

    if (req.user?.role !== 'agent') {
      return res.status(403).json({ success: false, error: 'Only agents can upload package photos.' });
    }
    if (checking.has(req.userId)) {
      return res.status(429).json({ success: false, error: 'Your previous photos are still being checked. Please wait a moment.' });
    }
    checking.add(req.userId);
    claimed = true;

    const urls = [];
    const ready = []; // { body, mime, ext } — every file is checked and cleaned before ANY upload
    const redactions = [];

    for (const file of files) {
      const buffer = file.buffer;

      const detected = await fileTypeFromBuffer(buffer);
      if (!detected || !IMAGE_MIMES.includes(detected.mime)) {
        logSuspiciousActivity('R2 upload rejected — MIME mismatch', {
          claimed: file.mimetype, detected: detected?.mime ?? 'unknown',
          userId: req.userId, ip: req.ip,
        });
        return res.status(400).json({
          success: false,
          error: 'File type verification failed. Only JPEG, PNG, and WebP images are allowed.',
        });
      }

      const headerStr = buffer.slice(0, 1024).toString('latin1');
      if (headerStr.includes('<?php') || headerStr.includes('<?=') || headerStr.includes('<script')) {
        logSuspiciousActivity('R2 upload rejected — executable code detected', { userId: req.userId, ip: req.ip });
        return res.status(400).json({ success: false, error: 'File contains executable code and was rejected.' });
      }

      ready.push({ body: buffer, mime: detected.mime, ext: `.${detected.ext}` });
    }

    // Package photos are public: blur phone numbers, emails, websites and
    // bank / M-Pesa details, and strip metadata (GPS etc.). Photos are
    // scanned in parallel (bounded by the OCR worker pool). Fail closed —
    // if any photo can't be checked, nothing is uploaded.
    if (PACKAGE_IMAGE_REDACTION) {
      try {
        const cleaned = await Promise.all(ready.map((f) => redactContactDetails(f.body, f.mime)));
        cleaned.forEach((c, i) => {
          ready[i].body = c.buffer;
          if (c.redactions.length) {
            redactions.push({ file: i, regions: c.redactions.length, types: [...new Set(c.redactions.flatMap((r) => r.types))] });
          }
        });
      } catch (err) {
        // A file that cannot be decoded will never pass: say so, rather than
        // "try again in a minute", which is only true when the scanner failed.
        if (UNREADABLE_IMAGE.test(String(err?.message))) {
          logger.warn('Package photo could not be read', { error: err.message, userId: req.userId });
          return res.status(400).json({
            success: false,
            error: 'One of the photos could not be opened. Please choose another photo.',
          });
        }
        logger.error('Package image contact scan failed', { error: err.message, userId: req.userId });
        return res.status(503).json({
          success: false,
          error: "We couldn't check your photos for contact details right now. Please try again in a minute.",
        });
      }
    }

    for (const { body, mime, ext } of ready) {
      const uid = crypto.randomBytes(16).toString('hex');
      const key = `packages/${req.userId ?? 'anon'}/${Date.now()}-${uid}${ext}`;

      await R2.send(new PutObjectCommand({
        Bucket: BUCKET, Key: key, Body: body, ContentType: mime,
      }));

      const publicUrl = `${PUBLIC_URL}/${key}`;
      urls.push(publicUrl);
      logFileUpload(req.userId, key, mime, body.length, true, req.ip);
    }

    if (redactions.length) {
      logger.warn('SECURITY: contact details blurred in package photos', { userId: req.userId, redactions });
    }
    req.imageUrls = urls;
    req.imageRedactions = redactions;
    next();

  } catch (error) {
    if (error instanceof PhotoCheckError) return photoCheckFailed(res, error);
    logger.error('R2 image upload failed', { error: error.message, userId: req.userId });
    return res.status(500).json({ success: false, error: 'Image upload failed. Please try again.' });
  } finally {
    if (claimed) checking.delete(req.userId);
  }
};

// Step 3 — cleanup: delete images from R2 (package deletion + edit removals).
// Accepts the public URLs as stored in `image_urls`. Only ever strips keys
// that actually live under this PUBLIC_URL — anything else (a stray external
// URL, a null, etc.) is silently skipped rather than risking a malformed
// delete. Best-effort: never throws — a dangling R2 object after a DB write
// has already succeeded is a much smaller problem than a failed API response,
// so callers should fire this and log, not await-and-fail on it.
export const deleteImagesFromR2 = async (urls = [], ownerId) => {
  if (!ownerId) return { deleted: 0, failed: 0 };
  const ownPrefix = `packages/${ownerId}/`;
  const prefix = `${PUBLIC_URL}/`;
  const keys = (urls || [])
    .filter((u) => typeof u === 'string' && u.startsWith(prefix))
    .map((u) => u.slice(prefix.length))
    // image_urls is client-supplied, so it can name any object in the bucket.
    .filter((key) => key.startsWith(ownPrefix) && !key.includes('..'));

  if (keys.length === 0) return { deleted: 0, failed: 0 };

  try {
    // DeleteObjectsCommand caps at 1000 keys/call — packages max out at 10
    // images, so a single batch is always enough here.
    const result = await R2.send(new DeleteObjectsCommand({
      Bucket: BUCKET,
      Delete: { Objects: keys.map((Key) => ({ Key })), Quiet: true },
    }));
    const failed = result.Errors?.length ?? 0;
    if (failed > 0) {
      logger.error('R2 image cleanup partial failure', { failed, errors: result.Errors });
    }
    return { deleted: keys.length - failed, failed };
  } catch (error) {
    logger.error('R2 image cleanup failed', { error: error.message, keys });
    return { deleted: 0, failed: keys.length };
  }
};

// =============================================================================
// DOCUMENT UPLOAD (new — agent documents flow)
// =============================================================================

const documentUpload = multer({
  storage: multer.memoryStorage(),
  fileFilter: (_req, file, cb) => {
    if (!DOCUMENT_MIMES.includes(file.mimetype)) {
      return cb(
        new Error(`Invalid file type: ${file.mimetype}. Allowed: jpeg, png, webp, pdf`),
        false
      );
    }
    cb(null, true);
  },
  limits: {
    fileSize: DOCUMENT_MAX_SIZE,
    files:    DOCUMENT_KEYS.length + 4, // +4 for up to 5 office_photo slots
    fields:   10,
    parts:    DOCUMENT_KEYS.length + 4 + 10,
  },
});

// Step 1 — parse multipart (accepts fields: incorporation | tourism | krapin | director_id | office_photo)
// office_photo accepts up to 5 images
export const parseDocumentData = (req, res, next) => {
  const fieldConfig = DOCUMENT_KEYS.map(k => ({
    name: k,
    maxCount: k === 'office_photo' ? 5 : 1,
  }));
  documentUpload.fields(fieldConfig)(req, res, (err) => {
    if (err instanceof multer.MulterError) {
      const msgs = {
        LIMIT_FILE_SIZE:       `File too large. Max ${DOCUMENT_MAX_SIZE / 1024 / 1024} MB per document.`,
        LIMIT_FILE_COUNT:      `Too many files. Max ${DOCUMENT_KEYS.length} documents at once.`,
        LIMIT_UNEXPECTED_FILE: 'Unexpected field name. Allowed: incorporation, tourism, krapin, director_id, office_photo.',
      };
      return res.status(400).json({ success: false, error: msgs[err.code] || err.message });
    }
    if (err) return res.status(400).json({ success: false, error: err.message });
    next();
  });
};

// Step 2 — validate & upload documents to R2 under documents/
export const uploadDocumentsToR2 = async (req, res, next) => {
  try {
    const files = req.files ?? {};

    // Reject unknown field names
    const unknownKeys = Object.keys(files).filter(k => !DOCUMENT_KEYS.includes(k));
    if (unknownKeys.length > 0) {
      return res.status(400).json({
        success: false,
        error: `Unexpected file field(s): ${unknownKeys.join(', ')}.`,
      });
    }

    if (Object.keys(files).length === 0) {
      req.documentUrls = {};
      return next();
    }

    const documentUrls = {}; // { incorporation: 'https://…', … }

    for (const docKey of DOCUMENT_KEYS) {
      if (!files[docKey]) continue;

      // office_photo supports multiple files; all others use only the first file
      const fileList = files[docKey];
      const uploadedUrls = [];

      for (const file of fileList) {
      let buffer = file.buffer;

      // ── Deep MIME check ────────────────────────────────────────────────
      let detected = await fileTypeFromBuffer(buffer);

      // PDFs: file-type detects as 'application/pdf'
      // Images: jpeg / png / webp
      if (!detected || !DOCUMENT_MIMES.includes(detected.mime)) {
        logSuspiciousActivity('R2 document upload rejected — MIME mismatch', {
          field: docKey, claimed: file.mimetype, detected: detected?.mime ?? 'unknown',
          userId: req.userId, ip: req.ip,
        });
        return res.status(400).json({
          success: false,
          error: `${docKey}: file type verification failed. Only JPEG, PNG, WebP, and PDF allowed.`,
        });
      }

      // ── Code injection check (header scan) ────────────────────────────
      // PDFs can embed JS — scan first 2KB for obvious injections
      const headerStr = buffer.slice(0, 2048).toString('latin1');
      if (
        headerStr.includes('<?php') ||
        headerStr.includes('<?=')   ||
        headerStr.includes('<script')
      ) {
        logSuspiciousActivity('R2 document upload rejected — executable code detected', {
          field: docKey, userId: req.userId, ip: req.ip,
        });
        return res.status(400).json({
          success: false,
          error: `${docKey}: file contains executable code and was rejected.`,
        });
      }

      // Office photos are shown on the public agent profile. Other documents are never altered.
      if (docKey === 'office_photo' && IMAGE_MIMES.includes(detected.mime)) {
        const photo = await redactPhoto(buffer);
        buffer = photo.buffer;
        detected = { mime: photo.mime, ext: photo.ext.slice(1) };
      }

      // ── Generate safe R2 key ───────────────────────────────────────────
      // Pattern: documents/{agentId}/{docType}/{timestamp}-{random}.{ext}
      const uid = crypto.randomBytes(16).toString('hex');
      const ext = detected.ext ? `.${detected.ext}` : path.extname(file.originalname).toLowerCase();
      const key = `documents/${req.userId ?? 'anon'}/${docKey}/${Date.now()}-${uid}${ext}`;

      // ── Upload to R2 ──────────────────────────────────────────────────
      await R2.send(new PutObjectCommand({
        Bucket:      PRIVATE_BUCKET,
        Key:         key,
        Body:        buffer,
        ContentType: detected.mime,
        // Documents are private — no public-read ACL
        // Access them via signed URLs on the backend
        Metadata: {
          agentId: String(req.userId ?? 'anon'),
          docType: docKey,
        },
      }));

        uploadedUrls.push(`${PUBLIC_URL}/${key}`);
        logFileUpload(req.userId, key, detected.mime, buffer.length, true, req.ip);
      } // end inner file loop

      // office_photo stores an array of URLs; all other doc types store a single URL string
      documentUrls[docKey] = docKey === 'office_photo' ? uploadedUrls : uploadedUrls[0];
    }

    req.documentUrls = documentUrls;
    next();

  } catch (error) {
    if (error instanceof PhotoCheckError) return photoCheckFailed(res, error);
    logger.error('R2 document upload failed', { error: error.message, userId: req.userId });
    return res.status(500).json({ success: false, error: 'Document upload failed. Please try again.' });
  }
};