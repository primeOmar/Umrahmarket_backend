// Rules the privacy policy relies on.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { db, resetAll, appModule, call, USER } from '../pesapal/helpers/harness.mjs';

const { saveContactInfo } = await appModule('controllers/onboarding.controller.js');
const { deleteAccount } = await appModule('services/accountDeletion.service.js');
const save = (body) => call(saveContactInfo, { user: { id: USER.id }, body });

beforeEach(() => { resetAll(); db.table('profiles').push({ id: USER.id, email: 'Me@test.invalid', phone: null }); });

test('the account email cannot be swapped for one nobody confirmed', async () => {
  const r = await save({ email: 'victim@test.invalid', phone: '+254712345678' });
  assert.deepEqual([r.statusCode, r.body.code], [400, 'EMAIL_NOT_CHANGED']);
  assert.equal(db.table('profiles')[0].email, 'Me@test.invalid');
});

test('the phone number saves when the email is the account email', async () => {
  const r = await save({ email: 'me@test.invalid', phone: '+254712345678' });
  assert.equal(r.statusCode, 200, JSON.stringify(r.body));
  assert.equal(db.table('profiles')[0].phone, '+254712345678');
});

test('an account that still holds money cannot be deleted', async () => {
  db.table('savings_accounts').push({ user_id: USER.id, balance_kes: 5000 });
  db.table('deposit_plans').push({ id: 'p1', user_id: USER.id, status: 'OVERDUE', paid_kes: 2000 }, { id: 'p2', user_id: USER.id, status: 'COMPLETED', paid_kes: 90000 });
  await assert.rejects(deleteAccount({ userId: USER.id, role: 'client' }), (e) => e.code === 'MONEY_HELD' && e.message.includes('7,000'));
  assert.equal(db.table('profiles')[0].email, 'Me@test.invalid');
});

test('passport details are never written to the logs', () => {
  for (const file of ['controllers/passport.controller.js', 'lib/passportOcr.js']) {
    const src = readFileSync(new URL(`../../${file}`, import.meta.url), 'utf8');
    for (const [, args] of src.matchAll(/logger\.\w+\(([\s\S]*?)\);/g)) {
      assert.doesNotMatch(args, /passportNumber\s*[:,]|surname|givenNames|dateOfBirth|extractedText|full_name|targetName/, `${file}: ${args.slice(0, 90)}`);
    }
  }
});
