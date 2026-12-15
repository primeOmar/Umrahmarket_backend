// Chat FAQs: superadmin CRUD (validated, audited) and the cached public list.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, resetAll, appModule, call, routeHandler } from '../pesapal/helpers/harness.mjs';

const svc = await appModule('services/faqs.service.js');
const routes = await appModule('routes/faqs.routes.js');
const admin = routes.faqsAdminRouter;
const list = routeHandler(admin, 'get', '/');
const create = routeHandler(admin, 'post', '/');
const update = routeHandler(admin, 'put', '/:id');
const toggle = routeHandler(admin, 'patch', '/:id/toggle');
const remove = routeHandler(admin, 'delete', '/:id');
const publicList = routeHandler(routes.default, 'get', '/');

const asAdmin = (h, req = {}) => call(h, { superadmin: { id: 7 }, ...req });
const GOOD = {
  question: 'How can I pay?', answer: 'M-Pesa or card at checkout.',
  strongKeywords: 'Mpesa, CARD', keywords: ['pay'], phrases: ['how do i pay'], active: true,
};
const audits = () => db.table('superadmin_audit_logs').filter((a) => a.resource_type === 'chat_faq');

beforeEach(() => { resetAll(); svc.invalidateFaqCache(); });

test('create: cleans and lower-cases terms, strips HTML, audits', async () => {
  const res = await asAdmin(create, { body: { ...GOOD, answer: '<b>M-Pesa</b> or card at checkout.' } });
  assert.equal(res.statusCode, 201, JSON.stringify(res.body));
  assert.deepEqual(res.body.data.strongKeywords, ['mpesa', 'card']);
  assert.equal(res.body.data.answer, 'M-Pesa or card at checkout.');
  assert.equal(audits()[0].action, 'FAQ_CREATED');
});

test('create: validation errors are clear (422)', async () => {
  assert.equal((await asAdmin(create, { body: { ...GOOD, question: 'hi' } })).statusCode, 422);
  assert.equal((await asAdmin(create, { body: { ...GOOD, answer: '' } })).statusCode, 422);
  const r = await asAdmin(create, { body: { ...GOOD, strongKeywords: '', keywords: [], phrases: [] } });
  assert.equal(r.statusCode, 422);
  assert.match(r.body.message, /keyword or phrase/);
  assert.equal(db.table('chat_faqs').length, 0);
});

test('update, toggle and delete; unknown or bad ids refused', async () => {
  const { body: { data: faq } } = await asAdmin(create, { body: GOOD });
  let res = await asAdmin(update, { params: { id: faq.id }, body: { ...GOOD, answer: 'Card or M-Pesa.' } });
  assert.equal(res.body.data.answer, 'Card or M-Pesa.');
  res = await asAdmin(toggle, { params: { id: faq.id } });
  assert.equal(res.body.data.active, false);
  res = await asAdmin(remove, { params: { id: faq.id } });
  assert.equal(res.statusCode, 200);
  assert.equal(db.table('chat_faqs').length, 0);
  assert.equal((await asAdmin(remove, { params: { id: faq.id } })).statusCode, 404);
  assert.equal((await asAdmin(update, { params: { id: 'nope' }, body: GOOD })).statusCode, 400);
});

test('public list: active only, no admin fields; cache cleared by admin changes', async () => {
  const { body: { data: a } } = await asAdmin(create, { body: GOOD });
  await asAdmin(create, { body: { ...GOOD, question: 'Hidden question?', active: false } });
  let res = await call(publicList, {});
  assert.equal(res.body.data.length, 1);
  assert.equal(res.body.data[0].question, 'How can I pay?');
  assert.equal('active' in res.body.data[0], false);
  await asAdmin(toggle, { params: { id: a.id } });
  res = await call(publicList, {});
  assert.equal(res.body.data.length, 0);
});

test('missing table: admin gets the migration message, public list is just empty', async () => {
  db.selectErrors.chat_faqs = { code: '42P01', message: 'relation "public.chat_faqs" does not exist' };
  const res = await asAdmin(list);
  assert.equal(res.statusCode, 503);
  assert.match(res.body.message, /2026-12-15_chat_faqs\.sql/);
  assert.deepEqual((await call(publicList, {})).body.data, []);
});

test('missing table as Supabase reports it (PGRST205): migration message, not a 500', async () => {
  db.selectErrors.chat_faqs = { code: 'PGRST205', message: "Could not find the table 'public.chat_faqs' in the schema cache" };
  const res = await asAdmin(list);
  assert.equal(res.statusCode, 503);
  assert.equal(res.body.code, 'MIGRATION_REQUIRED');
  assert.deepEqual((await call(publicList, {})).body.data, []);
});
