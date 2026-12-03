package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	proximus "github.com/PROXIMUS-RESEARCH-LABS-FOUNDATION/proximus-sdk-solana/go"
	"log"
	"os"
)

//go:embed request.json
var inputJSON []byte

func main() {
	var input proximus.SolanaPayment
	if err := json.Unmarshal(inputJSON, &input); err != nil {
		log.Fatal(err)
	}
	a, err := proximus.SolanaAction(input)
	if err != nil {
		log.Fatal(err)
	}
	client, err := proximus.NewClient(proximus.Options{APIKey: os.Getenv("PROXIMUS_API_KEY"), BaseURL: os.Getenv("PROXIMUS_API_URL")})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	review, err := client.Review(context.Background(), a)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(review.Verdict)
}
