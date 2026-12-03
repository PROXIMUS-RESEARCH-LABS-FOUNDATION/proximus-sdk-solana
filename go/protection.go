// SPDX-License-Identifier: Apache-2.0
package proximus

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"
)

type ProtectionRequirements struct {
	ExpectedEnvironment string   `json:"expected_environment"`
	MaxAgeSeconds       int      `json:"max_age_seconds"`
	RequiredChecks      []string `json:"required_checks"`
}
type Binding struct {
	Version        string   `json:"version"`
	Action         Action   `json:"action"`
	ActionDigest   string   `json:"action_digest"`
	Environment    string   `json:"environment"`
	Executable     bool     `json:"executable"`
	ExpiresAtMs    int64    `json:"expires_at_ms"`
	RequiredChecks []string `json:"required_checks"`
	MissingChecks  []string `json:"missing_checks"`
}
type ExecutionClaim struct {
	OK           bool      `json:"ok"`
	ExecutionID  string    `json:"execution_id"`
	RequestID    string    `json:"request_id"`
	Environment  string    `json:"environment"`
	ActionDigest string    `json:"action_digest"`
	ExpiresAt    time.Time `json:"expires_at"`
	ExpiresAtMs  int64     `json:"expires_at_ms"`
	Replayed     bool      `json:"replayed"`
	Execute      bool      `json:"execute"`
}

func RequireExecutable(action Action, review Review) error {
	if e := review.Validate(action.RequestID); e != nil {
		return e
	}
	if e := review.RequireAllow(); e != nil {
		return e
	}
	var binding Binding
	if e := json.Unmarshal(review.Details["binding"], &binding); e != nil {
		return fail("NOT_EXECUTABLE", "Missing decision binding.")
	}
	expected, _ := encode(action, 65536)
	actual, _ := encode(binding.Action, 65536)
	now := time.Now().UnixMilli()
	if action.Protection == nil || binding.Version != "proximus-decision-v1" || !binding.Executable || binding.Environment != action.Protection.ExpectedEnvironment || binding.Environment != review.Environment || !bytes.Equal(expected, actual) || binding.MissingChecks == nil || len(binding.MissingChecks) != 0 || binding.ExpiresAtMs <= now || binding.ExpiresAtMs > now+300000 || !match(`^[a-f0-9]{64}$`, binding.ActionDigest) {
		return fail("NOT_EXECUTABLE", "Decision is stale, incomplete or belongs to a different action.")
	}
	wanted, _ := json.Marshal(action.Protection.RequiredChecks)
	got, _ := json.Marshal(binding.RequiredChecks)
	if !bytes.Equal(wanted, got) {
		return fail("NOT_EXECUTABLE", "Required checks differ.")
	}
	return nil
}
func (c *Client) Protect(ctx context.Context, action Action, requirements *ProtectionRequirements) (Action, Review, error) {
	stable, e := action.snapshot()
	if e != nil {
		return stable, Review{}, e
	}
	environment := "production"
	if strings.HasPrefix(c.apiKey, "prox_test_") {
		environment = "sandbox"
	}
	if requirements == nil {
		requirements = stable.Protection
	}
	if requirements == nil {
		requirements = &ProtectionRequirements{ExpectedEnvironment: environment, MaxAgeSeconds: 120, RequiredChecks: []string{"action_rules", "decoded_effects"}}
		if stable.Network == "solana" {
			requirements.RequiredChecks = append(requirements.RequiredChecks, "external_state")
		}
	}
	if requirements.ExpectedEnvironment != environment {
		return stable, Review{}, fail("ENVIRONMENT_MISMATCH", "API key and action environments differ.")
	}
	copied := *requirements
	copied.RequiredChecks = append([]string(nil), requirements.RequiredChecks...)
	stable.Protection = &copied
	review, e := c.Review(ctx, stable)
	return stable, review, e
}

// ProtectAndExecute never retries the callback. Use claim.ExecutionID for provider idempotency.
func ProtectAndExecute[T any](ctx context.Context, c *Client, action Action, executionID string, requirements *ProtectionRequirements, execute func(context.Context, Action, ExecutionClaim, Review) (T, error)) (Review, T, error) {
	var zero T
	stable, review, e := c.Protect(ctx, action, requirements)
	if e != nil {
		return review, zero, e
	}
	if e = RequireExecutable(stable, review); e != nil {
		return review, zero, e
	}
	if executionID == "" {
		executionID = stable.RequestID
	}
	if e = identifier(executionID); e != nil {
		return review, zero, e
	}
	var claim ExecutionClaim
	if e = c.Request(ctx, "POST", "/v1/security/executions/claim", map[string]any{"action": stable, "execution_id": executionID}, "", &claim); e != nil {
		return review, zero, e
	}
	var binding Binding
	_ = json.Unmarshal(review.Details["binding"], &binding)
	if !claim.OK || !claim.Execute || claim.Replayed || claim.ExecutionID != executionID || claim.RequestID != stable.RequestID || claim.Environment != review.Environment || claim.ActionDigest != binding.ActionDigest || claim.ExpiresAtMs != binding.ExpiresAtMs || !claim.ExpiresAt.After(time.Now()) {
		return review, zero, fail("EXECUTION_NOT_AUTHORIZED", "Execution already claimed or not authorized. Reconcile with the provider.")
	}
	if e = RequireExecutable(stable, review); e != nil {
		return review, zero, e
	}
	if e = ctx.Err(); e != nil {
		return review, zero, e
	}
	result, e := execute(ctx, stable, claim, review)
	return review, result, e
}
func (c *Client) ReportExecution(ctx context.Context, executionID, status, transactionReference string) (map[string]any, error) {
	if e := identifier(executionID); e != nil {
		return nil, e
	}
	if !oneOf(status, "submitted", "failed", "unknown") {
		return nil, invalid("Invalid execution status.")
	}
	body := map[string]any{"execution_id": executionID, "status": status}
	if transactionReference != "" {
		body["transaction_reference"] = transactionReference
	}
	var out map[string]any
	e := c.Request(ctx, "POST", "/v1/security/executions/report", body, "", &out)
	return out, e
}
func (c *Client) FeeCapabilities(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	e := c.Request(ctx, "GET", "/v1/security/fees/capabilities", nil, "", &out)
	return out, e
}
func (c *Client) QuoteFee(ctx context.Context, reviewID, rail string) (map[string]any, error) {
	if e := identifier(reviewID); e != nil {
		return nil, e
	}
	if !oneOf(rail, "near", "solana", "evm", "bitcoin") {
		return nil, invalid("Invalid fee rail.")
	}
	var out map[string]any
	e := c.Request(ctx, "POST", "/v1/security/fees/quote", map[string]any{"review_request_id": reviewID, "rail": rail}, "", &out)
	return out, e
}
func (c *Client) SettleFee(ctx context.Context, quoteID, reference string) (map[string]any, error) {
	var out map[string]any
	e := c.Request(ctx, "POST", "/v1/security/fees/settle", map[string]any{"quote_id": quoteID, "transaction_reference": reference}, "", &out)
	return out, e
}

func WithContext(action Action, context map[string]any) (Action, error) {
	stable, e := action.snapshot()
	if e != nil {
		return stable, e
	}
	if stable.Context == nil {
		stable.Context = map[string]any{}
	}
	for key, value := range context {
		if previous, exists := stable.Context[key]; exists {
			a, _ := json.Marshal(previous)
			b, err := json.Marshal(value)
			if err != nil || !bytes.Equal(a, b) {
				return Action{}, fail("ACTION_CHANGED", "Context would replace a bound field.")
			}
		}
		stable.Context[key] = value
	}
	return stable.snapshot()
}

// Authorize creates a one-time authorization for a wallet reviewer adapter.
func (c *Client) Authorize(ctx context.Context, action Action) (Review, error) {
	_, authorized, err := ProtectAndExecute(ctx, c, action, action.RequestID, nil, func(_ context.Context, _ Action, claim ExecutionClaim, review Review) (Review, error) {
		details := make(map[string]json.RawMessage, len(review.Details)+1)
		for key, value := range review.Details {
			details[key] = append(json.RawMessage(nil), value...)
		}
		details["execution_claim"], _ = json.Marshal(claim)
		review.Details = details
		return review, nil
	})
	return authorized, err
}
func (c *Client) Capabilities(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.Request(ctx, "GET", "/v1/security/capabilities", nil, "", &out)
	return out, err
}
func AuthorizedAction(original Action, review Review) (Action, error) {
	var binding Binding
	if json.Unmarshal(review.Details["binding"], &binding) != nil {
		return Action{}, fail("NOT_EXECUTABLE", "Use a backend execution authorization, not a review-only response.")
	}
	bound, err := binding.Action.snapshot()
	if err != nil {
		return Action{}, err
	}
	comparison, _ := bound.snapshot()
	if original.Protection == nil {
		comparison.Protection = nil
	}
	expected, _ := encode(original, 65536)
	actual, _ := encode(comparison, 65536)
	if !bytes.Equal(expected, actual) {
		return Action{}, fail("ACTION_CHANGED", "Authorization belongs to another action.")
	}
	if err = RequireExecutable(bound, review); err != nil {
		return Action{}, err
	}
	var claim ExecutionClaim
	if json.Unmarshal(review.Details["execution_claim"], &claim) != nil || !claim.OK || !claim.Execute || claim.Replayed || identifier(claim.ExecutionID) != nil || claim.RequestID != bound.RequestID || claim.Environment != review.Environment || claim.ActionDigest != binding.ActionDigest || claim.ExpiresAtMs != binding.ExpiresAtMs || claim.ExpiresAt.UnixMilli() != binding.ExpiresAtMs {
		return Action{}, fail("EXECUTION_NOT_AUTHORIZED", "A fresh one-time execution authorization is required.")
	}
	return bound, nil
}
