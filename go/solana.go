// SPDX-License-Identifier: Apache-2.0
package proximus

import (
	"context"
	"encoding/json"
	"math/big"
	"strings"
)

func PublicKey(value string) error {
	alphabet := "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	if len(value) < 32 || len(value) > 44 {
		return invalid("Invalid Solana public key.")
	}
	n := new(big.Int)
	for _, c := range value {
		i := strings.IndexRune(alphabet, c)
		if i < 0 {
			return invalid("Invalid Solana public key.")
		}
		n.Mul(n, big.NewInt(58))
		n.Add(n, big.NewInt(int64(i)))
	}
	if len(n.Bytes())+len(value)-len(strings.TrimLeft(value, "1")) != 32 {
		return invalid("Invalid Solana public key length.")
	}
	return nil
}

type SolanaTransfer struct {
	Recipient string `json:"recipient"`
	Lamports  string `json:"lamports"`
}

// Version is encoded as "legacy" or 0 or 1 on the API.
type TransactionVersion string

const (
	LegacyTransaction TransactionVersion = "legacy"
	V0Transaction     TransactionVersion = "0"
	V1Transaction     TransactionVersion = "1"
)

func (v TransactionVersion) MarshalJSON() ([]byte, error) {
	switch v {
	case LegacyTransaction:
		return []byte(`"legacy"`), nil
	case V0Transaction:
		return []byte(`0`), nil
	case V1Transaction:
		return []byte(`1`), nil
	default:
		return nil, invalid("Use legacy, v0 or v1 transaction version.")
	}
}
func (v *TransactionVersion) UnmarshalJSON(b []byte) error {
	switch string(b) {
	case `"legacy"`:
		*v = LegacyTransaction
	case `0`:
		*v = V0Transaction
	case `1`:
		*v = V1Transaction
	default:
		return invalid("Use legacy, v0 or v1 transaction version.")
	}
	return nil
}

type SolanaPayment struct {
	RequestID         string             `json:"request_id"`
	Origin            string             `json:"origin"`
	Cluster           string             `json:"cluster"`
	Account           string             `json:"account"`
	TransactionBase64 string             `json:"transaction_base64"`
	Version           TransactionVersion `json:"version"`
	Transfers         []SolanaTransfer   `json:"transfers"`
}

func SolanaAction(p SolanaPayment) (Action, error) {
	if !oneOf(p.Cluster, "mainnet-beta", "devnet", "testnet", "localnet") || !oneOf(string(p.Version), "legacy", "0", "1") || len(p.Transfers) > 128 {
		return Action{}, invalid("Invalid cluster, version or transfers.")
	}
	if e := PublicKey(p.Account); e != nil {
		return Action{}, e
	}
	if _, e := base64Bytes(p.TransactionBase64, 16384); e != nil {
		return Action{}, e
	}
	for _, t := range p.Transfers {
		if e := PublicKey(t.Recipient); e != nil {
			return Action{}, e
		}
		if e := integer(t.Lamports, "18446744073709551615"); e != nil {
			return Action{}, e
		}
	}
	transfers := p.Transfers
	if transfers == nil {
		transfers = []SolanaTransfer{}
	}
	return (Action{RequestID: p.RequestID, Origin: p.Origin, Network: "solana", ActionType: "wallet_signature", Account: p.Account, Payload: map[string]any{"transaction_base64": p.TransactionBase64, "transaction_version": p.Version, "transfers": transfers}, Context: map[string]any{"cluster": p.Cluster}}).snapshot()
}
func (c *Client) ReviewTransaction(ctx context.Context, p SolanaPayment) (Review, error) {
	a, e := SolanaAction(p)
	if e != nil {
		return Review{}, e
	}
	return c.Review(ctx, a)
}
func ReviewAndSignTransaction[T any](ctx context.Context, p SolanaPayment, reviewer Reviewer, sign func(context.Context, string, TransactionVersion) (T, error)) (Review, T, error) {
	a, e := SolanaAction(p)
	if e != nil {
		var zero T
		return Review{}, zero, e
	}
	return ReviewAndExecute(ctx, a, reviewer, func(ctx context.Context, a Action, _ Review) (T, error) {
		version := LegacyTransaction
		if n, ok := a.Payload["transaction_version"].(json.Number); ok {
			version = TransactionVersion(n.String())
		}
		return sign(ctx, a.Payload["transaction_base64"].(string), version)
	})
}
