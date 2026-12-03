// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PROXIMUS Research Labs Foundation
/** Shared transport contract. Keep identical in all review SDK packages. */
export const SDK_VERSION = "0.2.0-alpha.5";
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type Network = "bank" | "evm" | "solana" | "bitcoin" | "agent" | "web";
export type ActionType = "wallet_approval" | "wallet_signature" | "card_payment" | "bank_transfer" | "account_recovery" | "web_session" | "agent_action";
export interface ReviewAction {
  request_id: string;
  network: Network;
  action_type: ActionType;
  origin: string;
  account?: string;
  payload: Record<string, Json>;
  context?: Record<string, Json>;
  user_ref_hash?: string;
  protection?: ProtectionRequirements;
}
export interface Review {
  ok: true;
  request_id: string;
  analysis_status: "completed";
  verdict: "allow" | "challenge" | "block";
  risk_score: number;
  environment: "sandbox" | "production";
  [key: string]: unknown;
}
export interface RequestOptions { signal?: AbortSignal }
export interface ClientOptions {
  /** Server-only secret. Never embed in a website, mobile app or desktop binary. */
  apiKey: string;
  baseUrl?: string;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
}
export type Reviewer = (action: ReviewAction, options?: RequestOptions) => Promise<Review>;
export class ProximusError extends Error {
  constructor(message: string, public readonly code: string, public readonly status?: number, public readonly retryAfter?: string | null) {
    super(message); this.name = "ProximusError";
  }
}
export class DecisionError extends ProximusError {
  constructor(public readonly review: Review) {
    super(`Protected action paused: ${review.verdict}.`, "DECISION_REQUIRED"); this.name = "DecisionError";
  }
}
export function requestId(): string {
  if (!globalThis.crypto?.randomUUID) throw new ProximusError("Provide a secure request ID or a crypto.randomUUID polyfill.", "CONFIGURATION");
  return globalThis.crypto.randomUUID();
}
export function identifier(value: string, label = "request ID"): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(value)) throw new ProximusError(`Invalid ${label}.`, "VALIDATION");
  return value;
}
export function text(value: string, label: string, max = 256): string {
  if (typeof value !== "string" || !value.trim() || value.length > max) throw new ProximusError(`Invalid ${label}.`, "VALIDATION");
  return value;
}
export function integer(value: string | bigint, label: string, max?: bigint): string {
  const str = typeof value === "bigint" ? value.toString() : value;
  if (typeof str !== "string" || !/^(0|[1-9][0-9]{0,77})$/.test(str) || (max !== undefined && BigInt(str) > max)) throw new ProximusError(`Use an exact non-negative integer string for ${label}.`, "VALIDATION");
  return str;
}
export function oneOf<T extends string>(value: T, values: readonly T[], label: string): T {
  if (!values.includes(value)) throw new ProximusError(`Invalid ${label}.`, "VALIDATION");
  return value;
}
export function origin(value: string): string {
  let u: URL;
  try { u = new URL(value); } catch { throw new ProximusError("Invalid application origin.", "VALIDATION"); }
  if (value.length > 2048 || !["http:", "https:"].includes(u.protocol) || u.username || u.password) throw new ProximusError("Invalid application origin.", "VALIDATION");
  return value;
}
export function snapshot<T>(value: T): T {
  const visit = (v: unknown, depth: number): unknown => {
    if (depth > 32) throw new ProximusError("JSON nesting exceeds 32 levels.", "VALIDATION");
    if (v === null || typeof v === "string" || typeof v === "boolean" || (typeof v === "number" && Number.isFinite(v))) return v;
    if (Array.isArray(v)) return Object.freeze(v.map(x => visit(x, depth + 1)));
    if (typeof v === "object" && v !== null && Object.getPrototypeOf(v) === Object.prototype) {
      const entries = Object.entries(v).filter(([, x]) => x !== undefined).map(([k, x]) => [k, visit(x, depth + 1)]);
      return Object.freeze(Object.fromEntries(entries));
    }
    throw new ProximusError("Use plain JSON; encode monetary values as integer strings.", "VALIDATION");
  };
  return visit(value, 0) as T;
}
export function validateAction(action: ReviewAction): ReviewAction {
  identifier(action.request_id); origin(action.origin);
  if (Object.keys(action).some(key => !["request_id", "network", "action_type", "origin", "account", "payload", "context", "user_ref_hash", "protection"].includes(key))) throw new ProximusError("Unknown review field.", "VALIDATION");
  if (action.context !== undefined && (!action.context || typeof action.context !== "object" || Array.isArray(action.context))) throw new ProximusError("Context must be an object.", "VALIDATION");
  const networks: Record<ActionType, readonly Network[]> = {
    wallet_approval: ["bitcoin", "evm", "solana"], wallet_signature: ["bitcoin", "evm", "solana"],
    card_payment: ["bank"], bank_transfer: ["bank"], account_recovery: ["bank", "web"], web_session: ["web"], agent_action: ["agent"]
  };
  if (!Object.hasOwn(networks, action.action_type) || !networks[action.action_type].includes(action.network)) throw new ProximusError("Unsupported action/network combination.", "VALIDATION");
  if (action.account !== undefined) text(action.account, "account");
  if (!action.payload || Array.isArray(action.payload) || typeof action.payload !== "object") throw new ProximusError("Payload must be an object.", "VALIDATION");
  if (action.user_ref_hash !== undefined && (typeof action.user_ref_hash !== "string" || !/^[a-fA-F0-9]{64}$/.test(action.user_ref_hash))) throw new ProximusError("Invalid user reference hash.", "VALIDATION");
  const result = snapshot(action);
  if (new TextEncoder().encode(JSON.stringify(result)).length > 65536) throw new ProximusError("Review exceeds 64 KiB.", "VALIDATION");
  return result;
}
export function validateReview(value: unknown, expectedId: string): Review {
  const r = value as Partial<Review> | null;
  if (!r || r.ok !== true || r.analysis_status !== "completed" || r.request_id !== expectedId || !["allow", "challenge", "block"].includes(r.verdict as string) || !["sandbox", "production"].includes(r.environment as string) || typeof r.risk_score !== "number" || !Number.isFinite(r.risk_score) || r.risk_score < 0 || r.risk_score > 1) {
    throw new ProximusError("The API did not return a valid matching security decision.", "INVALID_RESPONSE");
  }
  return snapshot(r) as Review;
}
export function requireAllow(review: Review): void {
  validateReview(review, review.request_id);
  if (review.verdict !== "allow") throw new DecisionError(review);
}
/** The callback receives the immutable payload that was reviewed. It must not substitute another payment. */
export async function reviewAndExecute<T>(action: ReviewAction, review: Reviewer, execute: (action: ReviewAction, decision: Review) => Promise<T>, options?: RequestOptions): Promise<{ review: Review; result: T }> {
  const stable = validateAction(action);
  if (options?.signal?.aborted) throw new ProximusError("Request cancelled.", "ABORTED");
  const decision = validateReview(await review(stable, options), stable.request_id);
  const authorized = authorizedAction(stable, decision);
  if (options?.signal?.aborted) throw new ProximusError("Request cancelled.", "ABORTED");
  return { review: decision, result: await execute(authorized, decision) };
}
async function readResponse(response: Response): Promise<unknown> {
  if (!response.body) throw new ProximusError("Empty API response.", "INVALID_RESPONSE");
  const reader = response.body.getReader(); const chunks: Uint8Array[] = []; let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read(); if (done) break;
      size += value.byteLength;
      if (size > 1048576) { await reader.cancel(); throw new ProximusError("API response exceeds 1 MiB.", "INVALID_RESPONSE"); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(size); let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  try { return JSON.parse(new TextDecoder().decode(bytes)); }
  catch { throw new ProximusError("API response is not valid JSON.", "INVALID_RESPONSE"); }
}
export function createClient(options: ClientOptions) {
  if (typeof window !== "undefined" || (typeof navigator !== "undefined" && navigator.product === "ReactNative")) throw new ProximusError("Use an authenticated application backend; do not put API keys in client applications.", "SERVER_ONLY");
  const apiKey = text(options.apiKey, "API key", 512);
  if (/\s/.test(apiKey)) throw new ProximusError("Invalid API key.", "CONFIGURATION");
  const base = new URL(options.baseUrl ?? "https://api.proximus.sh");
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(base.hostname);
  if ((base.protocol !== "https:" && !(local && base.protocol === "http:")) || base.username || base.password || base.search || base.hash) throw new ProximusError("Use an HTTPS base URL, or HTTP on loopback for local development.", "CONFIGURATION");
  const baseUrl = base.toString().replace(/\/$/, "");
  const fetcher = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 15000;
  if (typeof fetcher !== "function" || !Number.isFinite(timeoutMs) || timeoutMs < 1 || timeoutMs > 120000) throw new ProximusError("Invalid fetch implementation or timeout.", "CONFIGURATION");
  async function request(path: string, method: "GET" | "POST", body?: unknown, id?: string, requestOptions?: RequestOptions): Promise<unknown> {
    if (!/^\/v1\/[A-Za-z0-9_/-]+$/.test(path) || path.includes("..")) throw new ProximusError("Invalid API path.", "VALIDATION");
    const encoded = body === undefined ? undefined : JSON.stringify(snapshot(body));
    if (encoded && new TextEncoder().encode(encoded).length > 65536) throw new ProximusError("Request exceeds 64 KiB.", "VALIDATION");
    const controller = new AbortController(); const external = requestOptions?.signal;
    let timer: ReturnType<typeof setTimeout> | undefined; let cancel: () => void = () => {};
    const stopped = new Promise<never>((_, reject) => {
      cancel = () => { controller.abort(); reject(new ProximusError("Request cancelled.", "ABORTED")); };
      timer = setTimeout(() => { controller.abort(); reject(new ProximusError("Request timed out; retry with the same request ID.", "TIMEOUT")); }, timeoutMs);
      external?.addEventListener("abort", cancel, { once: true });
    });
    if (external?.aborted) cancel();
    try {
      const operation = async () => {
        if (controller.signal.aborted) throw new ProximusError("Request cancelled.", "ABORTED");
        const headers: Record<string, string> = { Authorization: `Bearer ${apiKey}`, Accept: "application/json", "X-Proximus-SDK": `typescript/${SDK_VERSION}` };
        if (encoded !== undefined) headers["Content-Type"] = "application/json";
        if (id) headers["Idempotency-Key"] = identifier(id);
        const response = await fetcher(`${baseUrl}${path}`, { method, headers, body: encoded, signal: controller.signal, redirect: "error", cache: "no-store", credentials: "omit" });
        if (!response.ok) {
          await response.body?.cancel();
          throw new ProximusError(`Proximus API returned HTTP ${response.status}.`, "HTTP_ERROR", response.status, response.headers.get("retry-after"));
        }
        return readResponse(response);
      };
      return await Promise.race([stopped, operation()]);
    } catch (error) {
      if (error instanceof ProximusError) throw error;
      throw new ProximusError("Network request failed; retry with the same request ID.", "NETWORK_ERROR");
    } finally { clearTimeout(timer); external?.removeEventListener("abort", cancel); }
  }
  const review: Reviewer = async (action, opts) => {
    const stable = validateAction(action);
    return validateReview(await request("/v1/review/action", "POST", stable, stable.request_id, opts), stable.request_id);
  };
  return Object.freeze({ review, request, ...protectionMethods({ review, request }, apiKey.startsWith("prox_test_") ? "sandbox" : "production"), async getReview(id: string, opts?: RequestOptions): Promise<Record<string, unknown>> {
    const data = await request(`/v1/reviews/${identifier(id)}`, "GET", undefined, undefined, opts) as Record<string, unknown>;
    if (!data || data.ok !== true || !data.review || typeof data.review !== "object" || (data.review as Record<string, unknown>).request_id !== id) throw new ProximusError("Invalid stored review response.", "INVALID_RESPONSE");
    return data.review as Record<string, unknown>;
  } });
}
export function base64Bytes(value: string, label: string, maxBytes = 32768): Uint8Array {
  if (typeof value !== "string" || !value.length || value.length > Math.ceil(maxBytes / 3) * 4 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw new ProximusError(`Invalid base64 ${label}.`, "VALIDATION");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const chars = value.replace(/=+$/, ""); const result: number[] = []; let bits = 0; let acc = 0;
  for (const char of chars) { acc = (acc << 6) | alphabet.indexOf(char); bits += 6; if (bits >= 8) { bits -= 8; result.push((acc >> bits) & 255); } }
  if ((acc & ((1 << bits) - 1)) !== 0 || result.length > maxBytes) throw new ProximusError(`Invalid base64 ${label}.`, "VALIDATION");
  return new Uint8Array(result);
}

export interface ProtectionRequirements {
  expected_environment: "sandbox" | "production";
  max_age_seconds: number;
  required_checks: ("action_rules" | "decoded_effects" | "isolation_forest" | "hidden_markov" | "external_state" | "threat_intelligence")[];
}
export interface ExecutionClaim {
  ok: true; execution_id: string; request_id: string; environment: string;
  action_digest: string; expires_at: string; expires_at_ms: number; replayed: boolean; execute: boolean;
}
export type FeeRail = "near" | "solana" | "evm" | "bitcoin";
export interface FeeQuote {
  ok: true; quote_id: string; review_request_id: string; action_digest: string; environment: string; rail: FeeRail; asset: string; chain: string;
  sender: string; recipient: string; amount_atomic: string; fee_atomic: string; rate_ppm: number; issued_at: string; expires_at: string;
  collection_status: "unpaid" | "confirmed";
}
function equalJson(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object" || Array.isArray(a) !== Array.isArray(b)) return false;
  const aa = a as Record<string, unknown>, bb = b as Record<string, unknown>;
  return Object.keys(aa).length === Object.keys(bb).length && Object.keys(aa).every(k => Object.hasOwn(bb, k) && equalJson(aa[k], bb[k]));
}
export function requireExecutable(action: ReviewAction, review: Review, now = Date.now()): void {
  validateReview(review, action.request_id); requireAllow(review);
  const binding = review.binding as Record<string, unknown> | undefined;
  if (!action.protection || !binding || binding.version !== "proximus-decision-v1" || binding.executable !== true || binding.environment !== action.protection.expected_environment || review.environment !== binding.environment || !equalJson(binding.action, action) || !Array.isArray(binding.missing_checks) || binding.missing_checks.length || !Array.isArray(binding.required_checks) || !equalJson(binding.required_checks, action.protection.required_checks) || typeof binding.action_digest !== "string" || !/^[a-f0-9]{64}$/.test(binding.action_digest) || typeof binding.expires_at_ms !== "number" || !Number.isSafeInteger(binding.expires_at_ms) || binding.expires_at_ms <= now || binding.expires_at_ms > now + 300000) {
    throw new ProximusError("Decision is stale, incomplete or does not bind this exact action and environment.", "NOT_EXECUTABLE");
  }
}
/** Validate a backend authorization before a frontend wallet callback. */
export function authorizedAction(original: ReviewAction, review: Review): ReviewAction {
  requireAllow(review);
  const binding = review.binding as Record<string, unknown> | undefined;
  if (!binding?.action) throw new ProximusError("Use a backend execution authorization, not a review-only response.", "NOT_EXECUTABLE");
  const bound = validateAction(binding.action as ReviewAction);
  const comparison = { ...bound };
  if (!original.protection) delete comparison.protection;
  if (!equalJson(original, comparison)) throw new ProximusError("Authorization belongs to another action.", "ACTION_CHANGED");
  requireExecutable(bound, review);
  requireExecutionClaim(bound, review, review.execution_claim as ExecutionClaim);
  return bound;
}
function requireExecutionClaim(action: ReviewAction, review: Review, claim: ExecutionClaim): void {
  const b = review.binding as Record<string, unknown>;
  if (!claim || claim.ok !== true || claim.execute !== true || claim.replayed !== false || typeof claim.execution_id !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(claim.execution_id) || claim.request_id !== action.request_id || claim.environment !== review.environment || claim.action_digest !== b.action_digest || claim.expires_at_ms !== b.expires_at_ms || Date.parse(claim.expires_at) !== claim.expires_at_ms || claim.expires_at_ms <= Date.now()) {
    throw new ProximusError("A fresh one-time execution authorization is required. Reconcile before retrying.", "EXECUTION_NOT_AUTHORIZED");
  }
}
function protectionMethods(client: {review: Reviewer; request: (path: string, method: "GET" | "POST", body?: unknown, id?: string, options?: RequestOptions) => Promise<unknown>}, environment: "sandbox" | "production") {
  const protect = async (action: ReviewAction, requirements: Partial<ProtectionRequirements> = {}, options?: RequestOptions) => {
    const stable = validateAction({ ...action, protection: { expected_environment: environment, max_age_seconds: 120, required_checks: action.network === "solana" ? ["action_rules", "decoded_effects", "external_state"] : ["action_rules", "decoded_effects"], ...action.protection, ...requirements } });
    if (stable.protection!.expected_environment !== environment) throw new ProximusError("API key and action environments differ.", "ENVIRONMENT_MISMATCH");
    const review = await client.review(stable, options);
    return Object.freeze({ action: stable, review });
  };
  return {
    protect,
    async authorize(action: ReviewAction, options: RequestOptions & { executionId?: string; requirements?: Partial<ProtectionRequirements> } = {}): Promise<Review> {
      const checked = await protect(action, options.requirements, options);
      requireExecutable(checked.action, checked.review);
      const executionId = identifier(options.executionId ?? action.request_id, "execution ID");
      const claim = await client.request("/v1/security/executions/claim", "POST", { action: checked.action, execution_id: executionId }, undefined, options) as ExecutionClaim;
      requireExecutionClaim(checked.action, checked.review, claim);
      if (claim.execution_id !== executionId) throw new ProximusError("Execution ID differs.", "EXECUTION_NOT_AUTHORIZED");
      requireExecutable(checked.action, checked.review);
      if (options.signal?.aborted) throw new ProximusError("Cancelled after authorization. Reconcile before retrying.", "ABORTED");
      return snapshot({ ...checked.review, execution_claim: claim });
    },
    capabilities(options?: RequestOptions) { return client.request("/v1/security/capabilities", "GET", undefined, undefined, options); },
    async protectAndExecute<T>(action: ReviewAction, execute: (action: ReviewAction, claim: ExecutionClaim, review: Review) => Promise<T>, options: RequestOptions & { executionId?: string; requirements?: Partial<ProtectionRequirements> } = {}) {
      const checked = await protect(action, options.requirements, options);
      requireExecutable(checked.action, checked.review);
      const executionId = identifier(options.executionId ?? action.request_id, "execution ID");
      const claim = await client.request("/v1/security/executions/claim", "POST", { action: checked.action, execution_id: executionId }, undefined, options) as ExecutionClaim;
      requireExecutionClaim(checked.action, checked.review, claim);
      if (claim.execution_id !== executionId) throw new ProximusError("Execution ID differs.", "EXECUTION_NOT_AUTHORIZED");
      requireExecutable(checked.action, checked.review);
      if (options.signal?.aborted) throw new ProximusError("Request cancelled after claim. Reconcile before retrying.", "ABORTED");
      // There is deliberately no callback retry. Use claim.execution_id as the
      // provider idempotency key and report the observed result separately.
      return { ...checked, claim: snapshot(claim), result: await execute(checked.action, snapshot(claim), checked.review) };
    },
    reportExecution(executionId: string, status: "submitted" | "failed" | "unknown", transactionReference?: string, options?: RequestOptions) {
      return client.request("/v1/security/executions/report", "POST", { execution_id: identifier(executionId), status, ...(transactionReference ? { transaction_reference: text(transactionReference, "transaction reference") } : {}) }, undefined, options);
    },
    feeCapabilities(options?: RequestOptions) { return client.request("/v1/security/fees/capabilities", "GET", undefined, undefined, options); },
    async quoteFee(reviewRequestId: string, rail: FeeRail, options?: RequestOptions): Promise<FeeQuote> {
      const quote = await client.request("/v1/security/fees/quote", "POST", {review_request_id: identifier(reviewRequestId), rail}, undefined, options) as FeeQuote;
      if (!quote || quote.ok !== true || quote.environment !== environment || quote.rail !== rail || !Number.isFinite(Date.parse(quote.expires_at)) || Date.parse(quote.expires_at) <= Date.now()) throw new ProximusError("Invalid or expired fee quote.", "INVALID_RESPONSE");
      integer(quote.fee_atomic, "fee"); return snapshot(quote);
    },
    settleFee(quoteId: string, transactionReference: string, options?: RequestOptions) { return client.request("/v1/security/fees/settle", "POST", {quote_id: text(quoteId, "quote ID"), transaction_reference: text(transactionReference, "transaction reference")}, undefined, options); }
  };
}

/** Add server-derived context before review. Existing chain/cluster fields cannot be replaced. */
export function withContext(action: ReviewAction, context: Record<string, Json>): ReviewAction {
  for (const [key,value] of Object.entries(context)) if (action.context && Object.hasOwn(action.context,key) && !equalJson(action.context[key],value)) throw new ProximusError("Context would replace a bound field.","ACTION_CHANGED");
  return validateAction({...action,context:{...action.context,...context}});
}
