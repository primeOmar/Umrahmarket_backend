// POST /api/documents — agents can submit documents again and again.
// Run: npm run test:documents
import { mock, test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, call, routeHandler } from '../pesapal/helpers/harness.mjs';

const here = (rel) => new URL(rel, import.meta.url).href;
mock.module(here('../../middleware/uploads/Uploadtocloudflare.js'), {
  namedExports: {
    parseDocumentData: (_req, _res, next) => next(),
    uploadDocumentsToR2: (_req, _res, next) => next(),
    parseFormData: (_req, _res, next) => next(),
    uploadImagesToR2: (_req, _res, next) => next(),
    deleteImagesFromR2: async () => {},
  },
});

const { default: router } = await import(here('../../routes/document.routes.js'));
const submit = routeHandler(router, 'post', '/');

const AGENT = '11111111-2222-4333-8444-555555555555';
const post = (documentUrls) => call(submit, { userId: AGENT, documentUrls });
const row = () => db.table('agent_documents').find((r) => r.user_id === AGENT);

beforeEach(() => {
  resetAll();
  db.unique.agent_documents = ['user_id'];
  db.table('profiles').push({ id: AGENT, approved: false, verification_status: 'pending' });
});

test('first submission creates the row with only the documents sent', async () => {
  const res = await post({ incorporation: 'r2/inc-1.pdf' });
  assert.equal(res.statusCode, 200);
  assert.equal(row().incorporation_doc, 'r2/inc-1.pdf');
  assert.equal(row().incorporation_status, 'pending');
  assert.equal(row().tourism_doc, undefined);
});

test('a later submission keeps documents submitted earlier', async () => {
  await post({ incorporation: 'r2/inc-1.pdf', tourism: 'r2/tour-1.pdf' });
  const res = await post({ krapin: 'r2/kra-1.pdf', office_photo: ['r2/o1.jpg', 'r2/o2.jpg'] });
  assert.equal(res.statusCode, 200);
  const r = row();
  assert.equal(r.incorporation_doc, 'r2/inc-1.pdf');
  assert.equal(r.tourism_doc, 'r2/tour-1.pdf');
  assert.equal(r.krapin_doc, 'r2/kra-1.pdf');
  assert.deepEqual(r.office_photo, ['r2/o1.jpg', 'r2/o2.jpg']);
  assert.equal(db.table('agent_documents').length, 1);
});

test('the same document can be replaced repeatedly; review resets to pending', async () => {
  await post({ tourism: 'r2/tour-1.pdf' });
  Object.assign(row(), { tourism_status: 'rejected', tourism_notes: 'Expired', tourism_reviewed_at: '2026-12-01', incorporation_doc: 'r2/inc.pdf', incorporation_status: 'approved' });
  for (const n of [2, 3, 4]) {
    const res = await post({ tourism: `r2/tour-${n}.pdf` });
    assert.equal(res.statusCode, 200);
  }
  const r = row();
  assert.equal(r.tourism_doc, 'r2/tour-4.pdf');
  assert.equal(r.tourism_status, 'pending');
  assert.equal(r.tourism_notes, null);
  assert.equal(r.tourism_reviewed_at, null);
  assert.equal(r.incorporation_status, 'approved', 'untouched documents keep their review');
  assert.equal(r.status, 'pending');
});

test('a rejected agent goes back to pending once no required document is rejected', async () => {
  const prof = db.table('profiles')[0];
  await post({ incorporation: 'r2/inc.pdf', tourism: 'r2/t.pdf' });
  // superadmin rejects both
  Object.assign(row(), { incorporation_status: 'rejected', tourism_status: 'rejected' });
  prof.verification_status = 'rejected';

  await post({ incorporation: 'r2/inc-2.pdf' });
  assert.equal(prof.verification_status, 'rejected', 'tourism is still rejected');

  await post({ tourism: 'r2/t-2.pdf' });
  assert.equal(prof.verification_status, 'pending');
  assert.equal(prof.approved, false, 'never auto-approved');
});

test('an approved agent stays approved while a replacement is reviewed', async () => {
  const prof = db.table('profiles')[0];
  Object.assign(prof, { approved: true, verification_status: 'approved' });
  await post({ director_id: 'r2/id-2.pdf' });
  assert.equal(prof.approved, true);
  assert.equal(prof.verification_status, 'approved');
});

test('two simultaneous first submissions end in one row with both documents', async () => {
  const [a, b] = await Promise.all([post({ incorporation: 'r2/inc.pdf' }), post({ krapin: 'r2/kra.pdf' })]);
  assert.equal(a.statusCode, 200);
  assert.equal(b.statusCode, 200);
  assert.equal(db.table('agent_documents').length, 1);
  assert.equal(row().incorporation_doc, 'r2/inc.pdf');
  assert.equal(row().krapin_doc, 'r2/kra.pdf');
});

test('no files → 400; database error → 500 without leaking details', async () => {
  assert.equal((await post({})).statusCode, 400);
  db.insertErrors.agent_documents = { code: 'XX000', message: 'secret internal detail' };
  const res = await post({ incorporation: 'r2/inc.pdf' });
  assert.equal(res.statusCode, 500);
  assert.doesNotMatch(res.body.error, /secret/);
});
