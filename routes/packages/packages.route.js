import express from 'express';
import { parseFormData, uploadImagesToR2 } from '../../middleware/uploads/Uploadtocloudflare.js';
import { getAgentPackages, getAllActivePackages, getPackageById } from '../../controllers/packages/getpackages.controller.js';
import { createPackage, updatePackage, deletePackage } from '../../controllers/packages/createpackages.controller.js';
import { createPackageBatch, confirmBatchPricing } from '../../controllers/packages/batchpackages.controller.js';
import { getItinerary, saveItinerary } from '../../controllers/packages/itinerary.controller.js';
import { getMySuspensions, acknowledgeSuspensions, reportChangesMade } from '../../controllers/packages/suspension.controller.js';
import { verifyToken } from '../../middleware/auth.middleware.js';
import { validatePackage } from '../../middleware/uploads/validatePackage.js';
// GATE REMOVED: requireApprovedAgent no longer wired into the pipelines
// below — agents can post/edit packages before document approval.
// Verification/documents can still be reviewed and approved independently;
// it just isn't required before creating a package. Re-add the import and
// drop it back into the two pipelines below to restore the gate.
// import { requireApprovedAgent } from '../../middleware/agentVerification.middleware.js';

const router = express.Router();

// GET /api/packages/all-active — public, no auth
router.get('/all-active', getAllActivePackages);

// POST /api/packages/create-packages
//
// Pipeline:
//  1. verifyToken          — authenticate the agent
//  2. parseFormData        — multer parses multipart body; req.body + req.files populated (nothing uploaded yet)
//  3. validatePackage      — reject early if required text fields are missing or invalid
//  4. uploadImagesToR2     — security scan + R2 upload only if validation passed
//  5. createPackage        — insert record into Supabase with image URLs
//
// NOTE: requireApprovedAgent gate removed — agents no longer need approved
// documents to create a package. See import comment above to restore.
router.post(
  '/create-packages',
  verifyToken,
  // requireApprovedAgent,
  parseFormData,
  validatePackage,
  uploadImagesToR2,
  createPackage
);

// POST /api/packages/batch — one template + up to a year of departures → Draft packages
router.post('/batch', verifyToken, parseFormData, uploadImagesToR2, createPackageBatch);
// POST /api/packages/batch/confirm — agent confirms pricing; packages then auto-activate
router.post('/batch/confirm', verifyToken, confirmBatchPricing);

// GET /api/packages/getagentpackages
router.get('/getagentpackages', verifyToken, getAgentPackages);

// Suspended packages (agent): login pop-up, acknowledge it, report fixes done.
// Registered before '/:id' so 'suspensions' is never read as a package id.
router.get('/suspensions', verifyToken, getMySuspensions);
router.post('/suspensions/seen', verifyToken, acknowledgeSuspensions);
router.post('/:id/suspension/changes-made', verifyToken, reportChangesMade);

// GET /api/packages/:id — single package fetch, incl. price_tiers.
// No verifyToken here: Active packages must stay reachable by guests. This
// means a logged-in agent viewing their own Draft/Inactive package via this
// fallback route currently gets the same 404 an anonymous visitor would —
// req.user is never populated without auth middleware. Wire in an
// optional-auth middleware here (one that decodes a token if present but
// doesn't reject its absence) if agents need to preview their own
// unpublished packages through this endpoint.
router.get('/:id', getPackageById);

// PUT /api/packages/:id — agent edits their own package (all fields + images)
// Same pipeline as create (approved-agent gate removed): auth → parse
// multipart → validate → upload any new images to R2 → update the record.
// Ownership is re-checked inside updatePackage itself, not just inferred
// from the token.
router.put(
  '/:id',
  verifyToken,
  // requireApprovedAgent,
  parseFormData,
  validatePackage,
  uploadImagesToR2,
  updatePackage
);

// DELETE /api/packages/:id — agent deletes their own package
router.delete('/:id', verifyToken, deletePackage);

// GET  /api/packages/:id/itinerary  — public
router.get('/:id/itinerary', getItinerary);

// POST /api/packages/:id/itinerary  — agent only
router.post('/:id/itinerary', verifyToken, saveItinerary);

export default router;