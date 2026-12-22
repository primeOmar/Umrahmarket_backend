import express from 'express';
import { S3Client, ListObjectsV2Command, GetObjectCommand } from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { requireAuth } from '../middleware/auth.middleware.js';
import { parseDocumentData, uploadDocumentsToR2 } from '../middleware/uploads/Uploadtocloudflare.js';
import { supabaseAdmin } from '../config/supabase.js';
import { isGoogleMapsUrl } from '../lib/agentPublicProfile.js';
import rateLimit from 'express-rate-limit';
import { PRIVATE_BUCKET } from '../config/privateBucket.js';

const router = express.Router();

const DOCUMENT_KEYS = ['incorporation', 'tourism', 'krapin', 'director_id', 'office_photo'];

// Columns per document type. Re-uploading a document resets its review:
// status back to pending, old reviewer notes and review time cleared.
const DOC_COLS = {
  incorporation: { doc: 'incorporation_doc', status: 'incorporation_status', notes: 'incorporation_notes', reviewedAt: 'incorporation_reviewed_at' },
  tourism:       { doc: 'tourism_doc',       status: 'tourism_status',       notes: 'tourism_notes',       reviewedAt: 'tourism_reviewed_at' },
  krapin:        { doc: 'krapin_doc',        status: 'krapin_status',        notes: 'krapin_notes',        reviewedAt: 'krapin_reviewed_at' },
  director_id:   { doc: 'director_id_doc',   status: 'director_id_status',   notes: 'director_id_notes',   reviewedAt: 'director_id_reviewed_at' },
  office_photo:  { doc: 'office_photo',      status: 'office_photo_status',  notes: 'office_photo_notes',  reviewedAt: 'office_photo_reviewed_at' },
};
// Must match REQUIRED_DOC_KEYS in superadmin_routes.js.
const REQUIRED_STATUS_COLS = ['incorporation', 'tourism', 'krapin', 'director_id'].map(k => DOC_COLS[k].status);

// Agents may submit as often as they need, but not hammer storage:
// 20 submissions per hour per agent.
const submitLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => `${req.userId || req.user?.id || req.ip}`,
  message: { success: false, error: 'Too many document submissions. Please wait a little and try again.' },
});

// ─── R2 client (read operations — presigned URLs) ─────────────────────────────
const R2 = new S3Client({
  region: 'auto',
  endpoint: `https://${process.env.CLOUDFLARE_ACCOUNT_ID}.r2.cloudflarestorage.com`,
  credentials: {
    accessKeyId:     process.env.CLOUDFLARE_R2_ACCESS_KEY_ID,
    secretAccessKey: process.env.CLOUDFLARE_R2_SECRET_ACCESS_KEY,
  },
});

const BUCKET = PRIVATE_BUCKET;

// ─── GET /api/documents ────────────────────────────────────────────────────────
// Returns upload status + presigned view URL (1 hr) for each document type.
router.get('/', requireAuth, async (req, res) => {
  try {
    const agentId = req.userId;

    // Fetch saved Maps URL from profile
    const { data: profile } = await supabaseAdmin
      .from('profiles')
      .select('office_maps_url')
      .eq('id', agentId)
      .single();
    const savedMapsUrl = profile?.office_maps_url || null;

    const { data: docRow } = await supabaseAdmin
      .from('agent_documents')
      .select(`
        incorporation_doc, incorporation_status,
        tourism_doc,       tourism_status,
        krapin_doc,        krapin_status,
        director_id_doc,   director_id_status,
        office_photo,      office_photo_status
      `)
      .eq('user_id', agentId)
      .maybeSingle();

    // Map each doc key to its per-item status column name.
    const STATUS_COL = {
      incorporation: 'incorporation_status',
      tourism:       'tourism_status',
      krapin:        'krapin_status',
      director_id:   'director_id_status',
      office_photo:  'office_photo_status',
    };

    // Resolve the real review status for a doc key.
    // 'approved' is returned as-is so DocumentsTab.normaliseStatus maps it
    // to 'verified'. Anything else with a file present falls back to 'uploaded'.
    const resolveStatus = (key, hasFile) => {
      if (!hasFile) return 'none';
      const s = docRow?.[STATUS_COL[key]];
      if (s === 'approved' || s === 'rejected') return s;
      return 'uploaded'; // pending / null → still awaiting review
    };

    const result = {};

    for (const docKey of DOCUMENT_KEYS) {
      const prefix = `documents/${agentId}/${docKey}/`;
      let rowValue = null;
      let dbStatus = 'none';

      if (docRow) {
        if (docKey === 'office_photo') {
          rowValue = Array.isArray(docRow.office_photo) ? docRow.office_photo : (docRow.office_photo ? [docRow.office_photo] : []);
          dbStatus = rowValue.length > 0 ? 'uploaded' : 'none';
        } else {
          const field = `${docKey === 'director_id' ? 'director_id_doc' : `${docKey}_doc`}`;
          rowValue = docRow[field];
          dbStatus = rowValue ? 'uploaded' : 'none';
        }
      }

      try {
        const { Contents } = await R2.send(new ListObjectsV2Command({
          Bucket: BUCKET,
          Prefix: prefix,
        }));

        if (Contents && Contents.length > 0) {
          const sorted = Contents.sort((a, b) => new Date(b.LastModified) - new Date(a.LastModified));

          if (docKey === 'office_photo') {
            const photos = await Promise.all(
              sorted.map(async (obj) => {
                const signedUrl = await getSignedUrl(
                  R2,
                  new GetObjectCommand({ Bucket: BUCKET, Key: obj.Key }),
                  { expiresIn: 3600 }
                );
                return { path: obj.Key, publicUrl: signedUrl, uploadedAt: obj.LastModified };
              })
            );

            result[docKey] = {
              status:     resolveStatus(docKey, true),
              photos,
              path:       photos[0].path,
              publicUrl:  photos[0].publicUrl,
              uploadedAt: photos[0].uploadedAt,
              ...(savedMapsUrl ? { mapsUrl: savedMapsUrl } : {}),
            };
            continue;
          }

          const latest = sorted[0];
          const signedUrl = await getSignedUrl(
            R2,
            new GetObjectCommand({ Bucket: BUCKET, Key: latest.Key }),
            { expiresIn: 3600 }
          );

          result[docKey] = {
            status:     resolveStatus(docKey, true),
            path:       latest.Key,
            publicUrl:  signedUrl,
            uploadedAt: latest.LastModified,
          };
          continue;
        }
      } catch (r2Error) {
        
      }

      if (docKey === 'office_photo') {
        if (rowValue && Array.isArray(rowValue) && rowValue.length > 0) {
          const photos = rowValue.map((url) => ({ path: url, publicUrl: url }));
          result[docKey] = {
            status:     resolveStatus(docKey, true),
            photos,
            path:       photos[0].path,
            publicUrl:  photos[0].publicUrl,
            uploadedAt: null,
            ...(savedMapsUrl ? { mapsUrl: savedMapsUrl } : {}),
          };
        } else {
          result[docKey] = {
            status: 'none',
            ...(savedMapsUrl ? { mapsUrl: savedMapsUrl } : {}),
            photos: [],
          };
        }
      } else {
        if (rowValue) {
          result[docKey] = {
            status:     resolveStatus(docKey, true),
            path:       rowValue,
            publicUrl:  rowValue,
            uploadedAt: null,
          };
        } else {
          result[docKey] = {
            status: 'none',
          };
        }
      }
    }

    return res.json({ success: true, data: result });

  } catch (error) {
    
    return res.status(500).json({ success: false, error: 'Failed to fetch documents.' });
  }
});

// Diagnostic only. It writes a test row, so it is off unless ENABLE_DEBUG_ROUTES=true.
router.get('/debug/status', (req, res, next) => (
  process.env.ENABLE_DEBUG_ROUTES !== 'true' ? res.status(404).json({ success: false, error: 'Not found' }) : next()
), requireAuth, async (req, res) => {
  try {
    

    // Check table existence
    const { data: tableInfo, error: tableError } = await supabaseAdmin
      .from('agent_documents')
      .select('*')
      .limit(0);

    if (tableError) {
      return res.json({
        success: false,
        table: 'not found',
        error: tableError.message,
      });
    }

    // Check record count
    const { count, error: countError } = await supabaseAdmin
      .from('agent_documents')
      .select('*', { count: 'exact', head: true });

    // Check RLS status
    const { data: rlsCheck, error: rlsError } = await supabaseAdmin
      .rpc('pg_class', {}, { count: 'exact' })
      .catch(() => ({ data: null, error: 'RLS check unavailable' }));

    // Try a test insert
    const testId = `test-${Date.now()}`;
    const testUserId = 'test-user-id';
    const { data: testData, error: testError } = await supabaseAdmin
      .from('agent_documents')
      .insert({
        user_id: testUserId,
        status: 'pending',
      })
      .select('id,user_id')
      .single()
      .catch(err => ({ data: null, error: err.message }));

    // Clean up test record if insert succeeded
    if (testData) {
      await supabaseAdmin
        .from('agent_documents')
        .delete()
        .eq('user_id', testUserId)
        .catch(() => {});
    }

    res.json({
      success: true,
      status: 'ok',
      table: 'agent_documents exists',
      recordCount: count || 0,
      testInsert: {
        success: !!testData,
        error: testError || null,
      },
    });
  } catch (error) {
    
    res.status(500).json({
      success: false,
      error: error.message,
    });
  }
});

// ─── POST /api/documents ──────────────────────────────────────────────────────
// Accepts any of: incorporation | tourism | krapin | director_id | office_photo
// (multipart/form-data), several at once. Agents can submit again and again:
// each submission only replaces the documents it includes, and those go back
// to 'pending' for superadmin review. Documents not included are kept as-is.
// Old files stay in storage (not deleted) so earlier submissions remain auditable.
// Middleware chain: requireAuth → submitLimiter → parseDocumentData → uploadDocumentsToR2 → handler
router.post('/',
  requireAuth,
  submitLimiter,
  parseDocumentData,
  uploadDocumentsToR2,
  async (req, res) => {
    const uploaded = req.documentUrls ?? {};
    const userId = req.userId;

    const now = new Date().toISOString();
    const changes = {};
    const resubmitted = [];
    for (const [key, cols] of Object.entries(DOC_COLS)) {
      const val = uploaded[key];
      if (!val || (Array.isArray(val) && val.length === 0)) continue;
      changes[cols.doc]        = key === 'office_photo' ? (Array.isArray(val) ? val : [val]) : val;
      changes[cols.status]     = 'pending';
      changes[cols.notes]      = null;
      changes[cols.reviewedAt] = null;
      resubmitted.push(key);
    }

    if (!userId || resubmitted.length === 0) {
      return res.status(400).json({ success: false, error: 'No files provided.' });
    }

    const SELECT = 'id,user_id,status,submitted_at,' + REQUIRED_STATUS_COLS.join(',');
    const update = { ...changes, status: 'pending', submitted_at: now, updated_at: now };

    const updateExisting = () => supabaseAdmin
      .from('agent_documents')
      .update(update)
      .eq('user_id', userId)
      .select(SELECT)
      .maybeSingle();

    try {
      // Update first; insert only when the agent has no row yet. If two
      // submissions race to create the row, the loser's insert hits the
      // unique user_id and falls back to an update instead of failing.
      let { data: savedDoc, error } = await updateExisting();
      if (error) throw error;

      if (!savedDoc) {
        const ins = await supabaseAdmin
          .from('agent_documents')
          .insert({ user_id: userId, ...update })
          .select(SELECT)
          .single();
        if (ins.error?.code === '23505') {
          ({ data: savedDoc, error } = await updateExisting());
          if (error) throw error;
        } else if (ins.error) {
          throw ins.error;
        } else {
          savedDoc = ins.data;
        }
      }

      // A rejected agent who has now replaced every rejected required
      // document goes back to 'pending' (never to approved — only a
      // superadmin can approve). Approved agents stay approved while the
      // new files wait for review.
      const stillRejected = REQUIRED_STATUS_COLS.some(c => savedDoc?.[c] === 'rejected');
      if (!stillRejected) {
        const { error: profErr } = await supabaseAdmin
          .from('profiles')
          .update({ verification_status: 'pending', updated_at: now })
          .eq('id', userId)
          .eq('verification_status', 'rejected');
        if (profErr) console.error('[documents] profile status reset failed:', profErr.message);
      }

      return res.json({
        success: true,
        message: 'Documents submitted for review.',
        data: {
          uploaded,
          resubmitted,
          document: {
            id: savedDoc?.id,
            user_id: savedDoc?.user_id,
            status: savedDoc?.status,
            submitted_at: savedDoc?.submitted_at,
          },
        },
      });
    } catch (error) {
      console.error('[documents] save failed:', error?.message || error);
      return res.status(500).json({ success: false, error: 'Your files were received but could not be saved. Please try again.' });
    }
  }
);

// ─── PATCH /api/documents/office-location ─────────────────────────────────────
// Saves agent's Google Maps URL to profiles table

router.patch('/office-location', requireAuth, async (req, res) => {
  try {
    const { mapsUrl } = req.body;
    if (!mapsUrl) return res.status(400).json({ success: false, error: 'mapsUrl is required.' });

    // A real https Google Maps link only: this link is shown publicly, so it
    // must not be usable to point pilgrims at the agency's own website.
    if (typeof mapsUrl !== 'string' || !isGoogleMapsUrl(mapsUrl)) {
      return res.status(400).json({ success: false, error: 'Please provide a valid Google Maps URL.' });
    }

    const { error } = await supabaseAdmin
      .from('profiles')
      .update({ office_maps_url: mapsUrl.trim(), updated_at: new Date().toISOString() })
      .eq('id', req.userId);

    if (error) throw error;

    return res.json({ success: true, message: 'Office location saved.' });
  } catch (error) {
    
    return res.status(500).json({ success: false, error: 'Failed to save office location.' });
  }
});

export default router;