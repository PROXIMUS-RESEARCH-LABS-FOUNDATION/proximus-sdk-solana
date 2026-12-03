package proximus

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fixtureCase struct {
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	Expected  map[string]any  `json:"expected"`
	Signature bool            `json:"signature"`
}

func fixtures(t *testing.T) ([]fixtureCase, []fixtureCase) {
	t.Helper()
	b, e := os.ReadFile("testdata/fixtures.json")
	if e != nil {
		t.Fatal(e)
	}
	var f struct {
		Cases   []fixtureCase `json:"cases"`
		Invalid []fixtureCase `json:"invalid"`
	}
	if e = decode(b, &f); e != nil {
		t.Fatal(e)
	}
	return f.Cases, f.Invalid
}
func buildFixture(raw json.RawMessage, signature bool) (Action, error) {
	var input SolanaPayment
	if e := json.Unmarshal(raw, &input); e != nil {
		return Action{}, e
	}
	return SolanaAction(input)
}
func firstAction(t *testing.T) Action {
	cases, _ := fixtures(t)
	a, e := buildFixture(cases[0].Input, false)
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func decision(a Action, v Verdict) Review {
	risk := 0.1
	return Review{OK: true, RequestID: a.RequestID, AnalysisStatus: "completed", Verdict: v, RiskScore: &risk, Environment: "sandbox"}
}
func TestSharedFixtures(t *testing.T) {
	cases, invalids := fixtures(t)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			a, e := buildFixture(c.Input, c.Signature)
			if e != nil {
				t.Fatal(e)
			}
			b, _ := encode(a, 65536)
			var actual map[string]any
			if e = decode(b, &actual); e != nil {
				t.Fatal(e)
			}
			if !reflect.DeepEqual(actual, c.Expected) {
				t.Fatalf("wire mismatch: %s", b)
			}
		})
	}
	for _, c := range invalids {
		t.Run("reject_"+c.Name, func(t *testing.T) {
			if _, e := buildFixture(c.Input, false); e == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}
func TestExecutionGates(t *testing.T) {
	a := firstAction(t)
	for _, v := range []Verdict{Allow, Challenge, Block} {
		called := false
		_, _, e := ReviewAndExecute(context.Background(), a, func(_ context.Context, a Action) (Review, error) { return authorization(a, v), nil }, func(_ context.Context, _ Action, _ Review) (string, error) { called = true; return "sent", nil })
		if called != (v == Allow) || (e == nil) != (v == Allow) {
			t.Fatalf("gate failed: %v %v", v, e)
		}
	}
	_, _, e := ReviewAndExecute(context.Background(), a, func(_ context.Context, a Action) (Review, error) {
		r := decision(a, Allow)
		r.RequestID = "wrong"
		return r, nil
	}, func(_ context.Context, _ Action, _ Review) (string, error) {
		t.Fatal("executed mismatched response")
		return "", nil
	})
	if e == nil {
		t.Fatal("missing mismatch error")
	}
}
func TestSnapshotMutation(t *testing.T) {
	a := firstAction(t)
	_, _, e := ReviewAndExecute(context.Background(), a, func(_ context.Context, a Action) (Review, error) {
		a.Payload["changed"] = true
		return decision(a, Allow), nil
	}, func(_ context.Context, _ Action, _ Review) (string, error) {
		t.Fatal("executed changed action")
		return "", nil
	})
	var apiErr *Error
	if !errors.As(e, &apiErr) || apiErr.Code != "ACTION_CHANGED" {
		t.Fatal(e)
	}
	if _, ok := a.Payload["changed"]; ok {
		t.Fatal("original mutated")
	}
}
func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, e := ReviewAndExecute(ctx, firstAction(t), func(context.Context, Action) (Review, error) { t.Fatal("called reviewer"); return Review{}, nil }, func(context.Context, Action, Review) (string, error) { t.Fatal("executed"); return "", nil })
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
func TestConfigurationAndSize(t *testing.T) {
	for _, base := range []string{"http://example.com", "https://user:secret@example.com", "https://example.com?x=y", "https://example.com#x"} {
		if _, e := NewClient(Options{APIKey: "prox_test_fixture", BaseURL: base}); e == nil {
			t.Fatal("accepted " + base)
		}
	}
	a := firstAction(t)
	a.Payload["large"] = strings.Repeat("x", 65536)
	if a.Validate() == nil {
		t.Fatal("accepted oversized request")
	}
}
func TestTransport(t *testing.T) {
	a := firstAction(t)
	for _, mode := range []string{"ok", "redirect", "rate", "mismatch", "missing_score", "bad_json", "huge", "timeout", "stored"} {
		t.Run(mode, func(t *testing.T) {
			var count atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				count.Add(1)
				if r.Header.Get("Authorization") != "Bearer prox_test_fixture" {
					t.Error("missing authorization")
				}
				if r.Header.Get("Cookie") != "" {
					t.Error("cookie leaked")
				}
				if mode == "stored" {
					json.NewEncoder(w).Encode(map[string]any{"ok": true, "review": map[string]any{"request_id": a.RequestID}})
					return
				}
				if r.URL.Path != "/v1/review/action" || r.Header.Get("Idempotency-Key") != a.RequestID {
					t.Error("wrong path or idempotency")
				}
				b, _ := io.ReadAll(r.Body)
				var submitted Action
				if decode(b, &submitted) != nil || submitted.RequestID != a.RequestID {
					t.Error("wrong action")
				}
				switch mode {
				case "redirect":
					w.Header().Set("Location", "/redirected")
					w.WriteHeader(302)
					return
				case "rate":
					w.Header().Set("Retry-After", "12")
					w.WriteHeader(429)
					return
				case "bad_json":
					io.WriteString(w, "not json")
					return
				case "huge":
					io.WriteString(w, strings.Repeat("x", 1048577))
					return
				case "timeout":
					time.Sleep(80 * time.Millisecond)
				}
				review := decision(a, Allow)
				if mode == "mismatch" {
					review.RequestID = "other"
				}
				if mode == "missing_score" {
					review.RiskScore = nil
				}
				json.NewEncoder(w).Encode(review)
			}))
			defer server.Close()
			timeout := time.Second
			if mode == "timeout" {
				timeout = 20 * time.Millisecond
			}
			client, e := NewClient(Options{APIKey: "prox_test_fixture", BaseURL: server.URL, Timeout: timeout})
			if e != nil {
				t.Fatal(e)
			}
			defer client.Close()
			if mode == "stored" {
				_, e = client.GetReview(context.Background(), a.RequestID)
			} else {
				_, e = client.Review(context.Background(), a)
			}
			if mode == "ok" || mode == "stored" {
				if e != nil {
					t.Fatal(e)
				}
			} else if e == nil {
				t.Fatal("expected failure")
			}
			if count.Load() != 1 {
				t.Fatalf("unexpected retry %d", count.Load())
			}
			var apiErr *Error
			if mode == "redirect" && (!errors.As(e, &apiErr) || apiErr.Status != 302) {
				t.Fatal(e)
			}
			if mode == "rate" && (!errors.As(e, &apiErr) || apiErr.Status != 429 || apiErr.RetryAfter != "12") {
				t.Fatal(e)
			}
		})
	}
}

func TestSolanaSignerVersions(t *testing.T) {
	cases, _ := fixtures(t)
	for _, c := range cases {
		var p SolanaPayment
		json.Unmarshal(c.Input, &p)
		_, signed, e := ReviewAndSignTransaction(context.Background(), p, func(_ context.Context, a Action) (Review, error) { return authorization(a, Allow), nil }, func(_ context.Context, tx string, version TransactionVersion) (string, error) {
			if tx != p.TransactionBase64 || version != p.Version {
				t.Fatal("wrong transaction/version")
			}
			return "signed", nil
		})
		if e != nil || signed != "signed" {
			t.Fatal(e)
		}
	}
}

func TestAdditionalDecisionMetadata(t *testing.T) {
	a := firstAction(t)
	raw, _ := json.Marshal(decision(a, Allow))
	var data map[string]json.RawMessage
	json.Unmarshal(raw, &data)
	data["policy"] = json.RawMessage(`{"version":"enterprise_7","reason":"reviewed"}`)
	raw, _ = json.Marshal(data)
	var review Review
	if err := json.Unmarshal(raw, &review); err != nil {
		t.Fatal(err)
	}
	if string(review.Details["policy"]) != `{"version":"enterprise_7","reason":"reviewed"}` {
		t.Fatal("metadata lost")
	}
	if err := review.Validate(a.RequestID); err != nil {
		t.Fatal(err)
	}
}

func authorization(a Action, v Verdict) Review {
	r := decision(a, v)
	if a.Protection == nil {
		a.Protection = &ProtectionRequirements{ExpectedEnvironment: "sandbox", MaxAgeSeconds: 120, RequiredChecks: []string{"action_rules", "decoded_effects"}}
	}
	expiry := time.Now().UnixMilli() + 120000
	b := Binding{Version: "proximus-decision-v1", Action: a, Environment: r.Environment, ActionDigest: strings.Repeat("a", 64), Executable: true, RequiredChecks: a.Protection.RequiredChecks, MissingChecks: []string{}, ExpiresAtMs: expiry}
	claim := ExecutionClaim{OK: true, ExecutionID: a.RequestID, RequestID: a.RequestID, Environment: r.Environment, ActionDigest: b.ActionDigest, Execute: true, Replayed: false, ExpiresAtMs: expiry, ExpiresAt: time.UnixMilli(expiry)}
	rb, _ := json.Marshal(b)
	rc, _ := json.Marshal(claim)
	r.Details = map[string]json.RawMessage{"binding": rb, "execution_claim": rc}
	return r
}
func TestReviewOnlyCannotExecute(t *testing.T) {
	a := firstAction(t)
	_, _, err := ReviewAndExecute(context.Background(), a, func(_ context.Context, a Action) (Review, error) { return decision(a, Allow), nil }, func(context.Context, Action, Review) (bool, error) {
		t.Fatal("review-only response executed")
		return true, nil
	})
	if err == nil {
		t.Fatal("expected authorization rejection")
	}
	for _, field := range []string{"execute", "replayed", "action_digest", "expires_at_ms", "request_id"} {
		r := authorization(a, Allow)
		var claim map[string]any
		json.Unmarshal(r.Details["execution_claim"], &claim)
		switch field {
		case "execute":
			claim[field] = false
		case "replayed":
			claim[field] = true
		case "expires_at_ms":
			claim[field] = 0
		default:
			claim[field] = "wrong"
		}
		r.Details["execution_claim"], _ = json.Marshal(claim)
		if _, e := AuthorizedAction(a, r); e == nil {
			t.Fatalf("accepted invalid %s", field)
		}
	}
}
