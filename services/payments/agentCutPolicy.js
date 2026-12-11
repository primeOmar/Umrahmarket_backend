// services/payments/agentCutPolicy.js
// The standard deduction on every booking, whatever way the pilgrim pays:
// PesaPal, Paystack (card / M-Pesa), M-Pesa via Daraja, pay in bits,
// Lipa Mdogo Mdogo. Pure constants, no I/O (financials.js imports this).
//
//   Agent receives EXACTLY package price − 6%.
//   Every transaction cost (PesaPal / Paystack / Safaricom fees, the cost of
//   sending the agency its money) is paid by Umrah Market out of the 6%;
//   whatever is left is Umrah Market's.
//
// Shown to agents as 2.9% payment processing + 1.6% marketing + 1.5% platform
// & system maintenance (Umrah Market's 3.1%), until the owner changes it.
// The only pilgrim-side extra: international cards pay +1.3% on top (told
// before paying), because they cost more to process.
//
// The frontend mirrors this in umrah-market/src/paymentPlans/agentCut.js.
export const AGENT_CUT_PCT = 6;
export const INTL_CARD_SURCHARGE_PCT = 1.3;
export const UMRAH_MARKET_SHARE_PCT = 3.1;   // marketing + platform
export const AGENT_CUT_BREAKDOWN = Object.freeze([
  { key: 'processing', label: 'Payment processing (M-Pesa, card and transfer costs)', pct: 2.9 },
  { key: 'marketing', label: 'Marketing your packages to pilgrims', pct: 1.6 },
  { key: 'platform', label: 'Platform & system maintenance', pct: 1.5 },
]);
