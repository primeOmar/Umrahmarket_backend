/**
 * Agent self-service profile — lets a logged-in agent edit the content
 * that shows up on their PUBLIC profile (agents.routes.js / AgentDetailPage):
 * logo, bio, years of experience, specialties, office location.
 * No website: agencies may not send pilgrims to their own sites, and text
 * with contact details is refused (lib/agentPublicProfile.js).
 *
 * Auth + scoping follow the same pattern as agent_documents.routes.js:
 * requireAuth, and every query is scoped to req.user.id — an agent can only
 * ever read/write their own row, never another agent's.
 *
 * NOTE: matches agent_documents.routes.js's auth pattern — requireAuth from
 * ../middleware/auth.middleware.js sets req.user (with req.user.id) after
 * verifying the Bearer access token against the profiles table.
 * */
import express from 'express';
import multer from 'multer';
import { supabaseAdmin as supabase } from '../config/supabase.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { PhotoCheckError, redactPhoto } from '../services/photoRedaction.service.js';
import { assertNoContactDetails, isGoogleMapsUrl } from '../lib/agentPublicProfile.js';

const router = express.Router();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB
  fileFilter: (req, file, cb) => {
    if (!/^image\/(png|jpe?g|webp|svg\+xml)$/.test(file.mimetype)) {
      return cb(new Error('Logo must be a PNG, JPG, WEBP, or SVG image'));
    }
    cb(null, true);
  },
});

// Whitelist of fields an agent is allowed to self-edit. Deliberately
// excludes verification_status, approved, agent_number, role, etc. — those
// stay admin-controlled (see SuperAdminDashboard). No website link either:
// agencies may not send pilgrims to their own sites to book outside UmrahMarket.
const EDITABLE_FIELDS = {
  companyName: 'company_name',
  bio: 'bio',
  yearsExperience: 'years_experience',
  specialties: 'specialties',
  officeMapsUrl: 'office_maps_url',
  logoUrl: 'logo_url',
};

function toRow(body, agentId) {
  const row = {};
  const ownLogos = `${process.env.SUPABASE_URL}/storage/v1/object/public/agent-logos/${agentId}/`;
  for (const [key, column] of Object.entries(EDITABLE_FIELDS)) {
    if (body[key] === undefined) continue;

    if (key === 'yearsExperience') {
      const n = Number(body[key]);
      if (!Number.isFinite(n) || n < 0 || n > 100) {
        throw new Error('yearsExperience must be a number between 0 and 100');
      }
      row[column] = Math.round(n);
    } else if (key === 'specialties') {
      if (!Array.isArray(body[key])) throw new Error('specialties must be an array of strings');
      row[column] = body[key].map((s) => String(s).trim().slice(0, 80)).filter(Boolean).slice(0, 20);
      row[column].forEach((s) => assertNoContactDetails('Specialties', s));
    } else if (key === 'bio') {
      const bio = String(body[key] ?? '').trim();
      if (bio.length > 2000) throw new Error('bio must be 2000 characters or fewer');
      assertNoContactDetails('Your bio', bio);
      row[column] = bio;
    } else if (key === 'logoUrl') {
      // Only a logo that went through POST /me/logo, where it was checked. Forms send the
      // current value back, so any other value is ignored instead of failing the save.
      if (body[key] === null || body[key] === '') row[column] = null;
      else if (String(body[key]).startsWith(ownLogos) && !String(body[key]).includes('..')) row[column] = String(body[key]);
    } else if (key === 'officeMapsUrl') {
      const url = String(body[key] ?? '').trim();
      if (url && !isGoogleMapsUrl(url)) throw new Error('Office location must be a Google Maps link (https://maps.app.goo.gl/… or https://www.google.com/maps/…).');
      row[column] = url || null;
    } else {
      row[column] = body[key] === null ? null : String(body[key]).trim();
      if (key === 'companyName') assertNoContactDetails('Your company name', row[column]);
    }
  }
  return row;
}

// ── GET /api/agents/me/profile ─────────────────────────────────────────────
// Full editable profile for the logged-in agent (superset of what the
// public GET /api/agents/:id returns).
router.get('/me/profile', requireAuth, async (req, res) => {
  try {
    const { data: agent, error } = await supabase
      .from('profiles')
      .select('id, first_name, last_name, company_name, verification_status, approved, agent_number, office_maps_url, bio, logo_url, years_experience, specialties, created_at')
      .eq('id', req.user.id)
      .eq('role', 'agent')
      .maybeSingle();

    if (error) throw error;
    if (!agent) return res.status(404).json({ success: false, message: 'Agent profile not found' });

    res.json({
      success: true,
      profile: {
        id: agent.id,
        businessName: agent.company_name,
        firstName: agent.first_name,
        lastName: agent.last_name,
        verificationStatus: agent.verification_status,
        approved: agent.approved,
        agentNumber: agent.agent_number,
        officeMapsUrl: agent.office_maps_url,
        bio: agent.bio,
        logoUrl: agent.logo_url,
        yearsExperience: agent.years_experience,
        specialties: agent.specialties || [],
        memberSince: agent.created_at ? new Date(agent.created_at).getFullYear() : null,
      },
    });
  } catch (err) {
    
    res.status(500).json({ success: false, message: 'Failed to load profile' });
  }
});

// ── PUT /api/agents/me/profile ─────────────────────────────────────────────
// Update the editable profile fields. Body is a partial object — only keys
// present in EDITABLE_FIELDS are written.
router.put('/me/profile', requireAuth, async (req, res) => {
  try {
    let row;
    try {
      row = toRow(req.body || {}, req.user.id);
    } catch (validationErr) {
      return res.status(400).json({ success: false, message: validationErr.message });
    }

    if (Object.keys(row).length === 0) {
      return res.status(400).json({ success: false, message: 'No editable fields provided' });
    }

    const { data: updated, error } = await supabase
      .from('profiles')
      .update(row)
      .eq('id', req.user.id)
      .eq('role', 'agent')
      .select('id, company_name, bio, logo_url, years_experience, specialties, office_maps_url')
      .maybeSingle();

    if (error) throw error;
    if (!updated) return res.status(404).json({ success: false, message: 'Agent profile not found' });

    res.json({
      success: true,
      profile: {
        businessName: updated.company_name,
        bio: updated.bio,
        logoUrl: updated.logo_url,
        yearsExperience: updated.years_experience,
        specialties: updated.specialties || [],
        officeMapsUrl: updated.office_maps_url,
      },
    });
  } catch (err) {
    
    res.status(500).json({ success: false, message: 'Failed to update profile' });
  }
});

// ── POST /api/agents/me/logo ────────────────────────────────────────────────
// Uploads a logo image to the `agent-logos` storage bucket and saves its
// public URL onto the agent's profile row.
router.post('/me/logo', requireAuth, upload.single('logo'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ success: false, message: 'No logo file provided' });

    if (req.user.role !== 'agent') return res.status(403).json({ success: false, message: 'Agents only' });

    // SVG is turned into pixels, so it cannot carry hidden text or scripts.
    let logo;
    try {
      logo = await redactPhoto(req.file.buffer, { transparent: true });
    } catch (checkErr) {
      if (!(checkErr instanceof PhotoCheckError)) throw checkErr;
      return res.status(checkErr.status).json({ success: false, message: checkErr.message });
    }
    const path = `${req.user.id}/logo-${Date.now()}${logo.ext}`;

    const { error: uploadErr } = await supabase.storage
      .from('agent-logos')
      .upload(path, logo.buffer, {
        contentType: logo.mime,
        upsert: true,
      });

    if (uploadErr) throw uploadErr;

    const { data: publicUrlData } = supabase.storage.from('agent-logos').getPublicUrl(path);
    const logoUrl = publicUrlData?.publicUrl;

    const { error: updateErr } = await supabase
      .from('profiles')
      .update({ logo_url: logoUrl })
      .eq('id', req.user.id)
      .eq('role', 'agent');

    if (updateErr) throw updateErr;

    res.json({ success: true, logoUrl });
  } catch (err) {
    
    res.status(500).json({ success: false, message: 'Failed to upload logo' });
  }
});

export default router;