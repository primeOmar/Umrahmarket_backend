// PesaPal regression: Lipa Mdogo Mdogo card deposits (settleCardTx, IPN hand-off, reconcile job).
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { db, pesapal, spies, resetAll, appModule, completed } from './helpers/harness.mjs';

const savings = await appModule('controllers/savings.controller.js');
const reconcile = await appModule('jobs/savingsReconcile.job.js');

let credits;
beforeEach(() => {
  resetAll();
  credits = [];
  db.onRpc('savings_credit_deposit', (args) => {
    credits.push(args);
    const tx = db.table('savings_transactions').find((t) => t.id === args.p_tx_id);
    if (tx && tx.status === 'PENDING') tx.status = 'SUCCESS';   // mimic the idempotent SQL function
    return { data: { credited: true }, error: null };
  });
});

const seedTx = (over = {}) => {
  const tx = {
    id: `stx-${Math.random().toString(16).slice(2, 8)}`,
    type: 'DEPOSIT', method: 'CARD', status: 'PENDING', amount_kes: 5000,
    pesapal_order_tracking_id: `trk-sav-${Math.random().toString(16).slice(2, 10)}`,
    created_at: new Date(Date.now() - 5 * 60_000).toISOString(),
    metadata: {},
    ...over,
  };
  db.table('savings_transactions').push(tx);
  return tx;
};
const row = (id) => db.table('savings_transactions').find((t) => t.id === id);

test('COMPLETED card deposit is credited once with the Pesapal confirmation code', async () => {
  const tx = seedTx();
  pesapal.status[tx.pesapal_order_tracking_id] = completed(5000);
  assert.equal(await savings.settleCardTx(tx), 'SUCCESS');
  assert.equal(credits.length, 1);
  assert.deepEqual(credits[0], {
    p_tx_id: tx.id, p_mpesa_ref: 'CONF123XYZ', p_result_code: 'CONF123XYZ', p_result_desc: 'Pesapal: COMPLETED',
  });
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(spies.savingsNotified, [tx.id]);
});

test('already-SUCCESS deposit is not re-queried or re-credited', async () => {
  const tx = seedTx({ status: 'SUCCESS' });
  assert.equal(await savings.settleCardTx(tx), 'SUCCESS');
  assert.equal(pesapal.calls.length, 0);
  assert.equal(credits.length, 0);
});

test('non-KES currency or amount mismatch → FAILED, not credited', async () => {
  let tx = seedTx();
  pesapal.status[tx.pesapal_order_tracking_id] = completed(5000, 'USD');
  assert.equal(await savings.settleCardTx(tx), 'FAILED');
  assert.match(row(tx.id).result_desc, /Currency mismatch/);

  tx = seedTx();
  pesapal.status[tx.pesapal_order_tracking_id] = completed(4000);
  assert.equal(await savings.settleCardTx(tx), 'FAILED');
  assert.match(row(tx.id).result_desc, /Amount mismatch/);
  assert.equal(row(tx.id).metadata.paid_amount, 4000);
  assert.equal(credits.length, 0);
});

test('FAILED / REVERSED → FAILED; INVALID stays PENDING until 30 min, then CANCELLED', async () => {
  let tx = seedTx();
  pesapal.status[tx.pesapal_order_tracking_id] = { payment_status_description: 'Reversed' };
  assert.equal(await savings.settleCardTx(tx), 'FAILED');

  tx = seedTx();
  pesapal.status[tx.pesapal_order_tracking_id] = { payment_status_description: 'Invalid' };
  assert.equal(await savings.settleCardTx(tx), 'PENDING');
  assert.equal(row(tx.id).status, 'PENDING');

  tx = seedTx({ created_at: new Date(Date.now() - 31 * 60_000).toISOString() });
  pesapal.status[tx.pesapal_order_tracking_id] = { payment_status_description: 'Invalid' };
  assert.equal(await savings.settleCardTx(tx), 'CANCELLED');
  assert.equal(row(tx.id).status, 'CANCELLED');
});

test('handleSavingsPesapalIpn ignores unknown orders and settles known ones', async () => {
  await savings.handleSavingsPesapalIpn('trk-nobody');
  assert.equal(credits.length, 0);

  const tx = seedTx();
  pesapal.status[tx.pesapal_order_tracking_id] = completed(5000);
  await savings.handleSavingsPesapalIpn(tx.pesapal_order_tracking_id);
  assert.equal(credits.length, 1);
});

test('reconcile job settles pending card deposits and expires abandoned ones', async () => {
  const fresh = seedTx({ created_at: new Date(Date.now() - 30_000).toISOString() });      // too young
  const due = seedTx();                                                                    // 5 min old
  const abandoned = seedTx({ created_at: new Date(Date.now() - 49 * 3600e3).toISOString() });
  const noTracking = seedTx({ pesapal_order_tracking_id: null });
  pesapal.status[due.pesapal_order_tracking_id] = completed(5000);

  await reconcile.runSavingsReconcile();

  assert.equal(row(fresh.id).status, 'PENDING');
  assert.equal(row(due.id).status, 'SUCCESS');
  assert.equal(row(abandoned.id).status, 'CANCELLED');
  assert.equal(row(noTracking.id).status, 'CANCELLED');
  assert.equal(credits.length, 1);

  await reconcile.runSavingsReconcile();                       // idempotent second run
  assert.equal(credits.length, 1);
});
