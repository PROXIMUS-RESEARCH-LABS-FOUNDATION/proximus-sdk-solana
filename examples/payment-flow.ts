// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PROXIMUS Research Labs Foundation
import {
  createClient, prepareAndExecutePayment,
  type PaymentFeeInput, type PaymentFeeEstimate, type PreparedPayment,
  type ReviewAction, type RequestOptions,
} from "@proximuslabs/sdk-solana";

/** Connect these two methods to your existing wallet or payment processor.
 * prepare must compose and verify every output before review. It must not sign
 * or submit. execute must use the exact reviewed action and provider idempotency.
 * An adapter that cannot collect the fees in the same approved operation must
 * reject preparation, rather than send a separate unapproved transfer.
 */
export interface PaymentProvider<T> {
  prepare(fees: PaymentFeeEstimate, options?: RequestOptions): Promise<PreparedPayment>;
  execute(action: ReviewAction, options: { idempotencyKey: string }): Promise<T>;
}

/** Call from your authenticated application backend after checking ownership.
 * Amounts, USD valuation and gas conversion come from your trusted payment
 * provider. All atomic amounts below use the same settlement asset.
 * Example: $100 + $1 PROXIMUS + $0.50 partner + up to $0.20 network = $101.70.
 * This function neither deploys a contract nor accesses a payer private key.
 */
export function protectedPayment<T>(apiKey: string, input: PaymentFeeInput, provider: PaymentProvider<T>, options?: RequestOptions) {
  const client = createClient({ apiKey });
  return prepareAndExecutePayment(
    input,
    (fees, opts) => provider.prepare(fees, opts),
    (action, opts) => client.authorize(action, opts),
    (action, claim) => provider.execute(action, { idempotencyKey: claim.execution_id }),
    options,
  );
}

export const exampleUsdPayment: PaymentFeeInput = {
  paymentAtomic: "10000",       // USD cents
  paymentUsdMicros: "100000000",
  partnerFeeAtomic: "50",
  networkReserveAtomic: "20",  // Provider cost converted to USD cents
  mode: "on_top",              // Recipient receives the full $100
};
