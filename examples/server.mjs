// Run on your backend with real validated inputs. No signing or charging occurs.
import { createSolanaClient, requireAllow } from "@proximuslabs/sdk-solana";

const client = createSolanaClient({
  apiKey: process.env.PROXIMUS_API_KEY,
  baseUrl: process.env.PROXIMUS_BASE_URL,
});
const review = await client.reviewTransaction({
  requestId: "sol_order_123_review_1",
  origin: "https://wallet.example",
  cluster: "devnet",
  account: process.env.SOLANA_PUBLIC_KEY,
  transactionBase64: process.env.UNSIGNED_TRANSACTION_BASE64,
  version: 0,
});
requireAllow(review); // Throws on challenge/block. Errors also pause execution.
console.log(review.verdict);
