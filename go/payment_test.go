package proximus

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestPaymentSharedContract(t *testing.T) {
	raw, e := os.ReadFile("testdata/payment-fixtures.json")
	if e != nil {
		t.Fatal(e)
	}
	var data struct {
		Fractions []struct{ USD, Numerator, Denominator string }
		Estimates []struct {
			Input    PaymentFeeInput
			Expected PaymentFeeEstimate
		}
	}
	if e = json.Unmarshal(raw, &data); e != nil {
		t.Fatal(e)
	}
	for _, f := range data.Fractions {
		got, e := PaymentSecurityFeeFraction(f.USD)
		if e != nil || got != (PaymentFraction{f.Numerator, f.Denominator}) {
			t.Fatalf("fraction %s: %v %v", f.USD, got, e)
		}
	}
	for _, f := range data.Estimates {
		got, e := EstimatePaymentFees(f.Input)
		if e != nil || !reflect.DeepEqual(got, f.Expected) {
			t.Fatalf("estimate %s: %v %v", f.Input.PaymentUsdMicros, got, e)
		}
	}
}
func TestPaymentValidation(t *testing.T) {
	input := PaymentFeeInput{"100000000", "100000000", "500000", "200000", "on_top"}
	q, e := EstimatePaymentFees(input)
	if e != nil {
		t.Fatal(e)
	}
	got, e := ReconcilePaymentGas(q, "120000")
	if e != nil || got.RefundAtomic != "80000" || got.ActualTotalAtomic != "101620000" {
		t.Fatal(got, e)
	}
	if _, e = ReconcilePaymentGas(q, "200001"); e == nil {
		t.Fatal("overrun accepted")
	}
	q.MaximumTotalAtomic = "1"
	if _, e = ReconcilePaymentGas(q, "0"); e == nil {
		t.Fatal("changed totals accepted")
	}
	for _, v := range []string{"-1", "01", "1.2", "", "1000000000000000000000000000000000000000000000000000000000000000000000000000000"} {
		input.PaymentAtomic = v
		if _, e := EstimatePaymentFees(input); e == nil {
			t.Fatal("invalid amount", v)
		}
	}
}
func TestPaymentExecutionGuard(t *testing.T) {
	input := PaymentFeeInput{"100000000", "100000000", "0", "0", "on_top"}
	action := Action{RequestID: "order", Network: "bank", ActionType: "card_payment", Origin: "https://shop.example", Payload: map[string]any{"amount_minor": "10100"}}
	calls := 0
	prepare := func(_ context.Context, f PaymentFeeEstimate) (PreparedPayment, error) {
		f.MaximumTotalAtomic = "1"
		return PreparedPayment{action, time.Now().UnixMilli() + 60000}, nil
	}
	authorize := func(_ context.Context, a Action) (Review, error) {
		a.Protection = &ProtectionRequirements{ExpectedEnvironment: "production", MaxAgeSeconds: 120, RequiredChecks: []string{"action_rules", "decoded_effects"}}
		expiry := time.Now().Add(120 * time.Second)
		b := Binding{Version: "proximus-decision-v1", Action: a, ActionDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Environment: "production", Executable: true, ExpiresAtMs: expiry.UnixMilli(), RequiredChecks: a.Protection.RequiredChecks, MissingChecks: []string{}}
		bind, _ := json.Marshal(b)
		claim, _ := json.Marshal(ExecutionClaim{OK: true, Execute: true, ExecutionID: a.RequestID, RequestID: a.RequestID, Environment: "production", ActionDigest: b.ActionDigest, ExpiresAtMs: b.ExpiresAtMs, ExpiresAt: expiry})
		score := 0.0
		return Review{OK: true, RequestID: a.RequestID, AnalysisStatus: "completed", Verdict: Allow, RiskScore: &score, Environment: "production", Details: map[string]json.RawMessage{"binding": bind, "execution_claim": claim}}, nil
	}
	execute := func(_ context.Context, a Action, c ExecutionClaim, f PaymentFeeEstimate) (string, error) {
		calls++
		if f.MaximumTotalAtomic != "101000000" {
			t.Fatal("mutated estimate")
		}
		return "submitted", nil
	}
	result, e := PrepareAndExecutePayment(context.Background(), input, prepare, authorize, execute)
	if e != nil || result.Result != "submitted" || calls != 1 {
		t.Fatal(result, e, calls)
	}
	calls = 0
	for _, kind := range []string{"block", "replay", "changed"} {
		bad := func(ctx context.Context, a Action) (Review, error) {
			r, _ := authorize(ctx, a)
			switch kind {
			case "block":
				r.Verdict = Block
			case "replay":
				var c ExecutionClaim
				json.Unmarshal(r.Details["execution_claim"], &c)
				c.Replayed = true
				r.Details["execution_claim"], _ = json.Marshal(c)
			case "changed":
				var b Binding
				json.Unmarshal(r.Details["binding"], &b)
				b.Action.Payload["amount_minor"] = "1"
				r.Details["binding"], _ = json.Marshal(b)
			}
			return r, nil
		}
		if _, e := PrepareAndExecutePayment(context.Background(), input, prepare, bad, execute); e == nil {
			t.Fatal(kind, "accepted")
		}
	}
	if calls != 0 {
		t.Fatal("unauthorized execution")
	}
	expired := func(context.Context, PaymentFeeEstimate) (PreparedPayment, error) {
		return PreparedPayment{action, 0}, nil
	}
	if _, e := PrepareAndExecutePayment(context.Background(), input, expired, authorize, execute); e == nil {
		t.Fatal("expired quote")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := PrepareAndExecutePayment(ctx, input, prepare, authorize, execute); e == nil {
		t.Fatal("cancelled")
	}
	uncertain := func(context.Context, Action, ExecutionClaim, PaymentFeeEstimate) (string, error) {
		calls++
		return "", fmt.Errorf("provider disconnected")
	}
	if _, e := PrepareAndExecutePayment(context.Background(), input, prepare, authorize, uncertain); e == nil || calls != 1 {
		t.Fatal("submission retried", e, calls)
	}
}
