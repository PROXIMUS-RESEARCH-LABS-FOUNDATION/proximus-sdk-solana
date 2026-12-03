// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PROXIMUS Research Labs Foundation
import { Decimal } from "decimal.js";
import { integer, ProximusError, snapshot, validateAction, withContext, reviewAndExecute, type RequestOptions, type Reviewer, type ReviewAction, type Review, type ExecutionClaim } from "./core.js";

const D = Decimal.clone({ precision: 110, rounding: Decimal.ROUND_HALF_EVEN });
const MICRO = BigInt(1000000), FRACTION_SCALE = BigInt(10) ** BigInt(36);
export const PAYMENT_SECURITY_PRICING_VERSION = "payment-security-power-2026-12-03-v1";
// Representation bound, not a pricing bracket. Covers blockchain-size amounts.
export const PAYMENT_SECURITY_MAX_USD_MICROS = BigInt(10) ** BigInt(78) - BigInt(1);
export const PAYMENT_SECURITY_FEE_ANCHORS = snapshot([
  { amount: 10, fee: 0.30 }, { amount: 100, fee: 1 }, { amount: 1000, fee: 4 },
  { amount: 10000, fee: 12 }, { amount: 100000, fee: 115 },
] as const);
export const PAYMENT_SECURITY_TAIL_EXPONENT = "0.8";

function amount(value: bigint, allowZero = true) {
  if (typeof value !== "bigint" || value < BigInt(allowZero ? 0 : 1) || value > PAYMENT_SECURITY_MAX_USD_MICROS) throw new ProximusError("Invalid payment amount.", "VALIDATION");
  return value;
}
function ratio(numerator: bigint, denominator: bigint) {
  let a = numerator, b = denominator;
  while (b !== BigInt(0)) { const remainder = a % b; a = b; b = remainder; }
  return { numerator: numerator / a, denominator: denominator / a };
}
/** Fee in USD micros as a high-precision fraction. No cent or atomic-unit rounding. */
export function paymentSecurityFeeFraction(usdMicros: bigint) {
  amount(usdMicros);
  if (usdMicros === BigInt(0)) return { numerator: BigInt(0), denominator: BigInt(1) };
  // F(p) = 0.75p / (15 + p). Below $10 the rate falls from <5% to 3%.
  if (usdMicros <= BigInt(10) * MICRO) return ratio(BigInt(750000) * usdMicros, BigInt(15000000) + usdMicros);
  const dollars = new D(usdMicros.toString()).div(MICRO.toString());
  let fee: Decimal | undefined;
  for (let i = 1; i < PAYMENT_SECURITY_FEE_ANCHORS.length; i++) {
    const upper = PAYMENT_SECURITY_FEE_ANCHORS[i]!, lower = PAYMENT_SECURITY_FEE_ANCHORS[i - 1]!;
    if (dollars.gt(upper.amount)) continue;
    if (dollars.eq(upper.amount)) return { numerator: BigInt(new D(upper.fee).mul(1000000).toFixed(0)), denominator: BigInt(1) };
    const exponent = new D(upper.fee).div(lower.fee).ln().div(new D(upper.amount).div(lower.amount).ln());
    fee = new D(lower.fee).mul(dollars.div(lower.amount).pow(exponent));
    break;
  }
  fee ??= new D(115).mul(dollars.div(100000).pow(PAYMENT_SECURITY_TAIL_EXPONENT));
  return ratio(BigInt(fee.mul(1000000).mul(FRACTION_SCALE.toString()).toFixed(0)), FRACTION_SCALE);
}

export type PaymentFeeInput = {
  paymentAtomic: string | bigint; paymentUsdMicros: string | bigint;
  partnerFeeAtomic: string | bigint; networkReserveAtomic: string | bigint; mode: "on_top" | "included";
};
/** Trusted backend inputs only. Partner terms and converted gas estimates come
 * from the integrator's server/provider, never browser-controlled fields.
 * Calculates terms. Does not sign, execute or mark revenue as collected.
 */
export function estimatePaymentFees(input: PaymentFeeInput) {
  const payment = amount(BigInt(integer(input.paymentAtomic, "payment")), false), usd = amount(BigInt(integer(input.paymentUsdMicros, "payment USD micros")), false);
  const partner = amount(BigInt(integer(input.partnerFeeAtomic, "partner fee"))), gas = amount(BigInt(integer(input.networkReserveAtomic, "network reserve")));
  if (!["on_top", "included"].includes(input.mode)) throw new ProximusError("Unsupported payment fee mode.", "VALIDATION");
  const fee = paymentSecurityFeeFraction(usd);
  const numerator = payment * fee.numerator, denominator = usd * fee.denominator;
  const proximus = (numerator + denominator - BigInt(1)) / denominator;
  const fees = proximus + partner + gas;
  const total = input.mode === "on_top" ? payment + fees : payment;
  const recipient = input.mode === "on_top" ? payment : payment - fees;
  if (recipient <= BigInt(0) || total > PAYMENT_SECURITY_MAX_USD_MICROS) throw new ProximusError("Fees exceed the available payment amount or supported precision.", "VALIDATION");
  return snapshot({
    pricing_version: PAYMENT_SECURITY_PRICING_VERSION, mode: input.mode,
    payment_atomic: payment.toString(), recipient_atomic: recipient.toString(),
    proximus_fee_atomic: proximus.toString(), partner_fee_atomic: partner.toString(),
    network_reserve_atomic: gas.toString(), maximum_total_atomic: total.toString(),
    service_fee_fraction_atomic: { numerator: numerator.toString(), denominator: denominator.toString() },
  });
}

export function reconcilePaymentGas(quote: PaymentFeeEstimate, actualNetworkCostAtomic: bigint) {
  if (quote.pricing_version !== PAYMENT_SECURITY_PRICING_VERSION || !["on_top", "included"].includes(quote.mode)) throw new ProximusError("Invalid payment estimate.", "VALIDATION");
  const payment = amount(BigInt(integer(quote.payment_atomic, "payment")), false);
  const recipient = amount(BigInt(integer(quote.recipient_atomic, "recipient amount")), false);
  const proximus = amount(BigInt(integer(quote.proximus_fee_atomic, "security fee")));
  const partner = amount(BigInt(integer(quote.partner_fee_atomic, "partner fee")));
  const total = amount(BigInt(integer(quote.maximum_total_atomic, "maximum total")), false);
  const actual = amount(actualNetworkCostAtomic), reserve = amount(BigInt(integer(quote.network_reserve_atomic, "network reserve")));
  if (total !== recipient + proximus + partner + reserve || (quote.mode === "included" ? total !== payment : recipient !== payment)) throw new ProximusError("Payment estimate totals do not match.", "VALIDATION");
  if (actual > reserve) throw new ProximusError("Network cost exceeds the approved reserve. No additional customer debit is authorized.", "NETWORK_RESERVE_EXCEEDED");
  return { network_cost_atomic: actual.toString(), refund_atomic: (reserve - actual).toString(), actual_total_atomic: (BigInt(quote.maximum_total_atomic) - reserve + actual).toString() };
}

export type PaymentFeeEstimate = ReturnType<typeof estimatePaymentFees>;

export interface PreparedPayment {
  /** Final unsigned action, including every transfer, fee and provider instruction. */
  action: ReviewAction;
  /** The payment provider's gas/route quote deadline, in Unix milliseconds. */
  expiresAtMs: number;
}

/** Prepare with your existing provider, then review and authorize the exact final
 * action before one execution callback. Preparation must not sign or submit.
 * Fee arithmetic is an estimate, not proof of collection or a price oracle.
 * The adapter must compose the fees into the payment and verify its outputs.
 */
export async function prepareAndExecutePayment<T>(
  input: PaymentFeeInput,
  prepare: (fees: PaymentFeeEstimate, options?: RequestOptions) => Promise<PreparedPayment>,
  reviewer: Reviewer,
  execute: (action: ReviewAction, claim: ExecutionClaim, fees: PaymentFeeEstimate) => Promise<T>,
  options?: RequestOptions,
): Promise<{ fees: PaymentFeeEstimate; review: Review; result: T }> {
  if (options?.signal?.aborted) throw new ProximusError("Request cancelled.", "ABORTED");
  const fees = estimatePaymentFees(input);
  const prepared = await prepare(fees, options);
  if (options?.signal?.aborted) throw new ProximusError("Request cancelled.", "ABORTED");
  const deadline = prepared.expiresAtMs;
  const checkDeadline = () => {
    if (!Number.isSafeInteger(deadline) || deadline <= Date.now()) throw new ProximusError("Payment quote expired. Prepare and review a new payment.", "EXPIRED_QUOTE");
  };
  checkDeadline();
  const action = withContext(validateAction(prepared.action), { payment_fee_estimate: fees, payment_quote_expires_at_ms: deadline });
  const result = await reviewAndExecute(action, reviewer, async (authorized, review) => {
    checkDeadline();
    return execute(authorized, snapshot(review.execution_claim as ExecutionClaim), fees);
  }, options);
  return { fees, ...result };
}
