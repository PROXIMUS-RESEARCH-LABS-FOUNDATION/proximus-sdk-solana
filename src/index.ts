// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PROXIMUS Research Labs Foundation
export * from "./core.js";
export * from "./payment.js";
import { base64Bytes, createClient, integer, oneOf, ProximusError, reviewAndExecute, validateAction, type ClientOptions, type RequestOptions, type Reviewer, type ReviewAction } from "./core.js";
export type SolanaCluster = "mainnet-beta" | "devnet" | "testnet" | "localnet";
export function publicKey(value: string): string {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  if (typeof value !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(value)) throw new ProximusError("Invalid Solana public key.", "VALIDATION");
  let n = 0n; for (const char of value) n = n * 58n + BigInt(alphabet.indexOf(char));
  const length = (value.match(/^1*/)?.[0].length ?? 0) + (n === 0n ? 0 : Math.ceil(n.toString(16).length / 2));
  if (length !== 32) throw new ProximusError("Solana public keys must decode to 32 bytes.", "VALIDATION");
  return value;
}
export interface SolanaPayment {
  requestId: string; origin: string; cluster: SolanaCluster; account: string;
  transactionBase64: string; version: "legacy" | 0 | 1;
  /** Optional caller-decoded transfer metadata; not verified against bytes by this alpha. */
  transfers?: { recipient: string; lamports: string | bigint }[];
}
export function solanaAction(input: SolanaPayment): ReviewAction {
  oneOf(input.cluster, ["mainnet-beta", "devnet", "testnet", "localnet"], "Solana cluster");
  if (input.version !== "legacy" && input.version !== 0 && input.version !== 1) throw new ProximusError("Unsupported Solana transaction version.", "VALIDATION");
  base64Bytes(input.transactionBase64, "transaction", 16384);
  if (input.transfers && input.transfers.length > 128) throw new ProximusError("Too many transfers.", "VALIDATION");
  const transfers = input.transfers?.map(t => ({ recipient: publicKey(t.recipient), lamports: integer(t.lamports, "lamports", (1n << 64n) - 1n) })) ?? [];
  return validateAction({ request_id: input.requestId, origin: input.origin, network: "solana", action_type: "wallet_signature", account: publicKey(input.account), payload: { transaction_base64: input.transactionBase64, transaction_version: input.version, transfers }, context: { cluster: input.cluster } });
}
/** Adapt your existing Wallet Standard or mobile signer; no private keys enter the SDK. */
export function reviewAndSignTransaction<T>(input: SolanaPayment, reviewer: Reviewer, sign: (transactionBase64: string, version: "legacy" | 0 | 1) => Promise<T>, options?: RequestOptions) {
  return reviewAndExecute(solanaAction(input), reviewer, action => sign(action.payload.transaction_base64 as string, action.payload.transaction_version as "legacy" | 0 | 1), options);
}
export function createSolanaClient(options: ClientOptions) {
  const client = createClient(options);
  return Object.freeze({ ...client, reviewTransaction: (input: SolanaPayment, opts?: RequestOptions) => client.review(solanaAction(input), opts) });
}
