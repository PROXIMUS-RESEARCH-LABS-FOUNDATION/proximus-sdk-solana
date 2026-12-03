// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PROXIMUS Research Labs Foundation
package proximus

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const Version = "0.2.0-alpha.5"

type Error struct {
	Code       string
	Status     int
	RetryAfter string
	Message    string
}

func (e *Error) Error() string         { return e.Message }
func fail(code, message string) error  { return &Error{Code: code, Message: message} }
func invalid(message string) error     { return fail("VALIDATION", message) }
func match(pattern, value string) bool { return regexp.MustCompile(pattern).MatchString(value) }
func identifier(v string) error {
	if !match(`^[A-Za-z0-9_-]{1,128}$`, v) {
		return invalid("Invalid request or event ID.")
	}
	return nil
}
func text(v, label string, max int) error {
	if strings.TrimSpace(v) == "" || !utf8.ValidString(v) || utf8.RuneCountInString(v) > max {
		return invalid("Invalid " + label + ".")
	}
	return nil
}
func oneOf(v string, values ...string) bool {
	for _, value := range values {
		if value == v {
			return true
		}
	}
	return false
}
func integer(v, maximum string) error {
	if !match(`^(0|[1-9][0-9]{0,77})$`, v) {
		return invalid("Use an exact non-negative integer string.")
	}
	if maximum != "" {
		n, _ := new(big.Int).SetString(v, 10)
		m, _ := new(big.Int).SetString(maximum, 10)
		if n.Cmp(m) > 0 {
			return invalid("Amount exceeds maximum.")
		}
	}
	return nil
}
func validOrigin(v string) error {
	u, e := url.Parse(v)
	if e != nil || u.Hostname() == "" || !oneOf(u.Scheme, "http", "https") || u.User != nil || len(v) > 2048 {
		return invalid("Invalid application origin.")
	}
	return nil
}
func encode(v any, max int) ([]byte, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return nil, invalid("Invalid JSON.")
	}
	if len(b) > max {
		return nil, invalid("Request too large.")
	}
	depth := 0
	quoted, escaped := false, false
	for _, c := range b {
		if quoted {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		if c == '"' {
			quoted = true
		}
		if c == '{' || c == '[' {
			depth++
			if depth > 33 {
				return nil, invalid("JSON nesting exceeds 32 levels.")
			}
		}
		if c == '}' || c == ']' {
			depth--
		}
	}
	return b, nil
}
func decode(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if e := d.Decode(out); e != nil {
		return fail("INVALID_RESPONSE", "Invalid JSON response.")
	}
	if d.Decode(new(any)) != io.EOF {
		return fail("INVALID_RESPONSE", "Invalid trailing JSON.")
	}
	return nil
}
func base64Bytes(v string, max int) ([]byte, error) {
	if v == "" || len(v) > ((max+2)/3)*4 {
		return nil, invalid("Invalid base64 envelope.")
	}
	b, e := base64.StdEncoding.Strict().DecodeString(v)
	if e != nil || len(b) > max || base64.StdEncoding.EncodeToString(b) != v {
		return nil, invalid("Invalid base64 envelope.")
	}
	return b, nil
}
func RequestID() string {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		panic("System random source unavailable")
	}
	return hex.EncodeToString(b)
}

type Action struct {
	Protection  *ProtectionRequirements `json:"protection,omitempty"`
	RequestID   string                  `json:"request_id"`
	Network     string                  `json:"network"`
	ActionType  string                  `json:"action_type"`
	Origin      string                  `json:"origin"`
	Payload     map[string]any          `json:"payload"`
	Account     string                  `json:"account,omitempty"`
	Context     map[string]any          `json:"context,omitempty"`
	UserRefHash string                  `json:"user_ref_hash,omitempty"`
}

func (a Action) Validate() error {
	if e := identifier(a.RequestID); e != nil {
		return e
	}
	if e := validOrigin(a.Origin); e != nil {
		return e
	}
	valid := false
	switch a.ActionType {
	case "wallet_approval", "wallet_signature":
		valid = oneOf(a.Network, "bitcoin", "evm", "solana")
	case "card_payment", "bank_transfer":
		valid = a.Network == "bank"
	case "account_recovery":
		valid = oneOf(a.Network, "bank", "web")
	case "web_session":
		valid = a.Network == "web"
	case "agent_action":
		valid = a.Network == "agent"
	}
	if !valid || a.Payload == nil {
		return invalid("Unsupported action/network or missing payload.")
	}
	if a.Account != "" {
		if e := text(a.Account, "account", 256); e != nil {
			return e
		}
	}
	if a.UserRefHash != "" && !match(`^[a-fA-F0-9]{64}$`, a.UserRefHash) {
		return invalid("Invalid user reference hash.")
	}
	_, e := encode(a, 65536)
	return e
}
func (a Action) snapshot() (Action, error) {
	if e := a.Validate(); e != nil {
		return Action{}, e
	}
	b, _ := encode(a, 65536)
	var copy Action
	e := decode(b, &copy)
	return copy, e
}

type Verdict string

const (
	Allow     Verdict = "allow"
	Challenge Verdict = "challenge"
	Block     Verdict = "block"
)

type Review struct {
	OK             bool     `json:"ok"`
	RequestID      string   `json:"request_id"`
	AnalysisStatus string   `json:"analysis_status"`
	Verdict        Verdict  `json:"verdict"`
	RiskScore      *float64 `json:"risk_score"`
	Environment    string   `json:"environment"`
	// Details preserves additional API fields, including engine and policy metadata.
	Details map[string]json.RawMessage `json:"-"`
}

func (r *Review) UnmarshalJSON(data []byte) error {
	type fields Review
	var parsed fields
	if err := json.Unmarshal(data, &parsed); err != nil {
		return err
	}
	var extra map[string]json.RawMessage
	if err := json.Unmarshal(data, &extra); err != nil {
		return err
	}
	for _, key := range []string{"ok", "request_id", "analysis_status", "verdict", "risk_score", "environment"} {
		delete(extra, key)
	}
	parsed.Details = extra
	*r = Review(parsed)
	return nil
}
func (r Review) MarshalJSON() ([]byte, error) {
	type fields Review
	encoded, err := json.Marshal(fields(r))
	if err != nil {
		return nil, err
	}
	var result map[string]json.RawMessage
	if err = json.Unmarshal(encoded, &result); err != nil {
		return nil, err
	}
	for key, value := range r.Details {
		if _, exists := result[key]; !exists {
			result[key] = value
		}
	}
	return json.Marshal(result)
}

func (r Review) Validate(id string) error {
	if !r.OK || r.RequestID != id || r.AnalysisStatus != "completed" || !oneOf(string(r.Verdict), "allow", "challenge", "block") || !oneOf(r.Environment, "sandbox", "production") || r.RiskScore == nil || math.IsNaN(*r.RiskScore) || math.IsInf(*r.RiskScore, 0) || *r.RiskScore < 0 || *r.RiskScore > 1 {
		return fail("INVALID_RESPONSE", "The API did not return a valid matching decision.")
	}
	return nil
}
func (r Review) RequireAllow() error {
	if e := r.Validate(r.RequestID); e != nil {
		return e
	}
	if r.Verdict != Allow {
		return fail("DECISION_REQUIRED", "Protected action paused: "+string(r.Verdict)+".")
	}
	return nil
}

type Reviewer func(context.Context, Action) (Review, error)

func ReviewAndExecute[T any](ctx context.Context, action Action, reviewer Reviewer, execute func(context.Context, Action, Review) (T, error)) (Review, T, error) {
	var zero T
	stable, e := action.snapshot()
	if e != nil {
		return Review{}, zero, e
	}
	if e = ctx.Err(); e != nil {
		return Review{}, zero, e
	}
	submitted, _ := stable.snapshot()
	r, e := reviewer(ctx, submitted)
	if e != nil {
		return r, zero, e
	}
	before, _ := encode(stable, 65536)
	after, err := encode(submitted, 65536)
	if err != nil || !bytes.Equal(before, after) {
		return r, zero, fail("ACTION_CHANGED", "Reviewer changed the action.")
	}
	if e = r.Validate(stable.RequestID); e != nil {
		return r, zero, e
	}
	if e = r.RequireAllow(); e != nil {
		return r, zero, e
	}
	if e = ctx.Err(); e != nil {
		return r, zero, e
	}
	authorized, e := AuthorizedAction(stable, r)
	if e != nil {
		return r, zero, e
	}
	result, e := execute(ctx, authorized, r)
	return r, result, e
}

type Options struct {
	APIKey  string
	BaseURL string
	Timeout time.Duration
}
type Client struct {
	apiKey, baseURL string
	http            *http.Client
}

func NewClient(options Options) (*Client, error) {
	if e := text(options.APIKey, "API key", 512); e != nil {
		return nil, e
	}
	for _, c := range options.APIKey {
		if c < 33 || c > 126 {
			return nil, invalid("Invalid API key.")
		}
	}
	if options.BaseURL == "" {
		options.BaseURL = "https://api.proximus.sh"
	}
	u, e := url.Parse(options.BaseURL)
	if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || !(u.Scheme == "https" || u.Scheme == "http" && oneOf(u.Hostname(), "localhost", "127.0.0.1", "::1")) {
		return nil, fail("CONFIGURATION", "Use HTTPS, or HTTP on loopback.")
	}
	if options.Timeout == 0 {
		options.Timeout = 15 * time.Second
	}
	if options.Timeout < 0 || options.Timeout > 120*time.Second {
		return nil, fail("CONFIGURATION", "Timeout must be 0-120 seconds.")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	return &Client{apiKey: options.APIKey, baseURL: strings.TrimRight(options.BaseURL, "/"), http: &http.Client{Timeout: options.Timeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *Client) Close() { c.http.CloseIdleConnections() }
func (c *Client) Request(ctx context.Context, method, path string, body any, id string, out any) error {
	if !oneOf(method, "GET", "POST") || !match(`^/v1/[A-Za-z0-9_/-]+$`, path) || strings.Contains(path, "..") {
		return invalid("Invalid API request.")
	}
	var reader io.Reader
	if body != nil {
		b, e := encode(body, 65536)
		if e != nil {
			return e
		}
		reader = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if e != nil {
		return invalid("Invalid request.")
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Proximus-SDK", "go/"+Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if id != "" {
		if e = identifier(id); e != nil {
			return e
		}
		req.Header.Set("Idempotency-Key", id)
	}
	// A nil GetBody prevents net/http replaying a payment POST after a reused connection fails.
	req.GetBody = nil
	response, e := c.http.Do(req)
	if e != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(e, context.DeadlineExceeded) {
			return fail("TIMEOUT", "Request timed out; retry with the same ID.")
		}
		return fail("NETWORK_ERROR", "Network request failed; retry with the same ID.")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return &Error{Code: "HTTP_ERROR", Status: response.StatusCode, RetryAfter: response.Header.Get("Retry-After"), Message: fmt.Sprintf("Proximus API returned HTTP %d.", response.StatusCode)}
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, 1048577))
	if e != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fail("NETWORK_ERROR", "Unable to read API response.")
	}
	if len(b) > 1048576 {
		return fail("INVALID_RESPONSE", "API response exceeds 1 MiB.")
	}
	return decode(b, out)
}
func (c *Client) Review(ctx context.Context, action Action) (Review, error) {
	stable, e := action.snapshot()
	if e != nil {
		return Review{}, e
	}
	var r Review
	e = c.Request(ctx, "POST", "/v1/review/action", stable, stable.RequestID, &r)
	if e != nil {
		return r, e
	}
	return r, r.Validate(stable.RequestID)
}
func (c *Client) GetReview(ctx context.Context, id string) (map[string]any, error) {
	if e := identifier(id); e != nil {
		return nil, e
	}
	var result struct {
		OK     bool           `json:"ok"`
		Review map[string]any `json:"review"`
	}
	if e := c.Request(ctx, "GET", "/v1/reviews/"+id, nil, "", &result); e != nil {
		return nil, e
	}
	if !result.OK || result.Review["request_id"] != id {
		return nil, fail("INVALID_RESPONSE", "Invalid stored review response.")
	}
	return result.Review, nil
}
