// controllers/packages/suspension.controller.js
// Agent side of package suspension (services/packageSuspension.service.js).
//   GET  /api/packages/suspensions                 → my suspended packages (login pop-up + banner)
//   POST /api/packages/suspensions/seen            → { packageIds } pop-up acknowledged
//   POST /api/packages/:id/suspension/changes-made → tell Umrah Market the fixes are done
import {
  agentSuspensions, markSeen, markChangesMade, SuspensionError,
} from '../../services/packageSuspension.service.js';

const fail = (res, err, fallback) => {
  if (err instanceof SuspensionError) return res.status(err.status).json({ success: false, code: err.code, message: err.message });
  return res.status(500).json({ success: false, message: fallback });
};

export const getMySuspensions = async (req, res) => {
  try {
    res.setHeader('Cache-Control', 'no-store');
    return res.json({ success: true, data: await agentSuspensions(req.user.id) });
  } catch (err) {
    return fail(res, err, 'Could not load package notices.');
  }
};

export const acknowledgeSuspensions = async (req, res) => {
  try {
    const updated = await markSeen({ agentId: req.user.id, packageIds: req.body?.packageIds });
    return res.json({ success: true, data: { updated } });
  } catch (err) {
    return fail(res, err, 'Could not save.');
  }
};

export const reportChangesMade = async (req, res) => {
  try {
    const out = await markChangesMade({ packageId: req.params.id, agentId: req.user.id });
    if (!out.changed) return res.status(409).json({ success: false, code: 'NOT_SUSPENDED', message: 'This package is not suspended.' });
    return res.json({ success: true, message: 'Thank you. Your package is now waiting for Umrah Market to review it.' });
  } catch (err) {
    return fail(res, err, 'Could not send.');
  }
};
