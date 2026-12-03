package proximus

import (
	"encoding/json"
	"testing"
	"time"
)

func TestProtectedBinding(t *testing.T) {
	a := Action{RequestID: "order", Network: "bank", ActionType: "card_payment", Origin: "https://shop.example", Payload: map[string]any{"amount_minor": "9007199254740993"}, Protection: &ProtectionRequirements{ExpectedEnvironment: "production", MaxAgeSeconds: 120, RequiredChecks: []string{"action_rules", "decoded_effects"}}}
	score := 0.0
	b := Binding{Version: "proximus-decision-v1", Action: a, ActionDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Environment: "production", Executable: true, ExpiresAtMs: time.Now().UnixMilli() + 120000, RequiredChecks: a.Protection.RequiredChecks, MissingChecks: []string{}}
	raw, _ := json.Marshal(b)
	r := Review{OK: true, RequestID: "order", AnalysisStatus: "completed", Verdict: Allow, RiskScore: &score, Environment: "production", Details: map[string]json.RawMessage{"binding": raw}}
	if e := RequireExecutable(a, r); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*Binding){func(b *Binding) { b.Executable = false }, func(b *Binding) { b.Environment = "sandbox" }, func(b *Binding) { b.ExpiresAtMs = 0 }, func(b *Binding) { b.MissingChecks = []string{"decoded_effects"} }, func(b *Binding) { b.Action.RequestID = "other" }} {
		bad := b
		mutate(&bad)
		raw, _ := json.Marshal(bad)
		r.Details["binding"] = raw
		if RequireExecutable(a, r) == nil {
			t.Fatal("unsafe binding accepted")
		}
	}
}
