use proximus_sdk_solana::*;
use std::time::Duration;
fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let key = std::env::var("PROXIMUS_API_KEY")?;
    let url =
        std::env::var("PROXIMUS_API_URL").unwrap_or_else(|_| "https://api.proximus.sh".into());
    let client = Client::with_options(key, &url, Duration::from_secs(15))?;
    let input: SolanaPayment = serde_json::from_str(include_str!("request.json"))?;
    let action = solana_action(&input)?;
    let review = client.review(&action, &Cancellation::new())?;
    println!("{:?}", review.verdict);
    // Call require_allow() before execution. Provider idempotency remains your responsibility.
    Ok(())
}
