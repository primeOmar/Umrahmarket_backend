// Shared Tesseract worker options for photo blurring and passport reading.
//
// cachePath: the English data (eng.traineddata) ships in the backend folder.
// tesseract.js looks for it in the cache folder, by default the folder the
// server was started from; started anywhere else it downloads the data at
// run time, which fails without internet.
//
// errorHandler: without one, tesseract.js re-throws a failed job inside its
// worker message handler, outside every try/catch, and Node exits: one
// unreadable photo would stop the server for everyone. The job's promise is
// rejected either way, so callers still see the failure and refuse the photo.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import logger from '../config/logger.js';

export const BACKEND_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const ocrWorkerOptions = (name) => ({
  cachePath: process.env.OCR_CACHE_PATH || BACKEND_DIR,
  errorHandler: (err) => logger.warn(`${name}: OCR job failed`, { error: String(err?.message ?? err) }),
});
