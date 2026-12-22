// An STK callback is only a hint: anyone can POST one. The result of record is
// Safaricom's answer to our own authenticated STK query.
import { stkQuery } from './Mpesaservice.js';
import logger from '../config/logger.js';

// Final failures. Anything unrecognised (for example 4999, "still processing")
// stays pending, because failing it could lose a payment that was really made.
const FINAL_FAILURES = new Set(['1', '17', '1001', '1019', '1025', '1032', '1037', '2001', '2028', '8006', '9999']);
const RETRY_DELAYS_MS = [5_000, 20_000, 60_000];

export function classifyStkResult(resultCode) {
  const code = String(resultCode ?? '');
  if (code === '0') return 'success';
  return FINAL_FAILURES.has(code) ? 'failed' : 'pending';
}

export async function queryStkOutcome(checkoutRequestId) {
  try {
    const result = await stkQuery(checkoutRequestId);
    const code = String(result.ResultCode ?? result.resultCode ?? '');
    return { state: classifyStkResult(code), code, desc: result.ResultDesc ?? result.resultDesc ?? null };
  } catch (err) {
    // Daraja answers with an HTTP error while a push is still being processed.
    logger.info('[mpesa] STK query not final', { checkoutRequestId, error: err.message });
    return { state: 'pending', code: '', desc: null };
  }
}

const inFlight = new Map();

/**
 * Calls onFinal(outcome, receipt) once Safaricom confirms a final result.
 * Repeated callbacks for the same checkout share one chain of queries; the
 * reconcile jobs pick up anything still pending afterwards.
 */
export async function whenConfirmed(checkoutRequestId, receipt, onFinal) {
  const running = inFlight.get(checkoutRequestId);
  if (running) {
    if (receipt) running.receipt = receipt;
    return;
  }
  const entry = { receipt };
  inFlight.set(checkoutRequestId, entry);

  const attempt = async (n) => {
    try {
      const outcome = await queryStkOutcome(checkoutRequestId);
      if (outcome.state !== 'pending') {
        await onFinal(outcome, entry.receipt);
      } else if (n < RETRY_DELAYS_MS.length) {
        setTimeout(() => attempt(n + 1), RETRY_DELAYS_MS[n]).unref();
        return;
      }
    } catch (err) {
      logger.error('[mpesa] settlement failed', { checkoutRequestId, error: err.message });
    }
    inFlight.delete(checkoutRequestId);
  };

  await attempt(0);
}
