// SPDX-License-Identifier: Apache-2.0
use crate::core::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
pub fn public_key(value: &str) -> Result<()> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if !(32..=44).contains(&value.len()) {
        return Err(invalid("Invalid Solana public key."));
    }
    let mut bytes = vec![0u8];
    for c in value.bytes() {
        let mut carry = ALPHABET
            .iter()
            .position(|v| *v == c)
            .ok_or_else(|| invalid("Invalid Solana public key."))? as u32;
        for b in bytes.iter_mut().rev() {
            carry += *b as u32 * 58;
            *b = (carry & 255) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 255) as u8);
            carry >>= 8;
        }
    }
    let length = bytes.iter().skip_while(|v| **v == 0).count()
        + value.bytes().take_while(|c| *c == b'1').count();
    if length != 32 {
        return Err(invalid("Invalid Solana public key length."));
    }
    Ok(())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionVersion {
    Legacy,
    V0,
    V1,
}
impl Serialize for TransactionVersion {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Legacy => s.serialize_str("legacy"),
            Self::V0 => s.serialize_u8(0),
            Self::V1 => s.serialize_u8(1),
        }
    }
}
impl<'de> Deserialize<'de> for TransactionVersion {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let value = Value::deserialize(d)?;
        if value == "legacy" {
            Ok(Self::Legacy)
        } else if value.as_u64() == Some(0) {
            Ok(Self::V0)
        } else if value.as_u64() == Some(1) {
            Ok(Self::V1)
        } else {
            Err(serde::de::Error::custom("Use legacy, v0 or v1"))
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SolanaTransfer {
    pub recipient: String,
    pub lamports: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SolanaPayment {
    pub request_id: String,
    pub origin: String,
    pub cluster: String,
    pub account: String,
    pub transaction_base64: String,
    pub version: TransactionVersion,
    #[serde(default)]
    pub transfers: Vec<SolanaTransfer>,
}
pub fn solana_action(p: &SolanaPayment) -> Result<Action> {
    if !matches!(
        p.cluster.as_str(),
        "mainnet-beta" | "devnet" | "testnet" | "localnet"
    ) || p.transfers.len() > 128
    {
        return Err(invalid("Invalid cluster or transfers."));
    }
    public_key(&p.account)?;
    base64_bytes(&p.transaction_base64, 16384)?;
    for t in &p.transfers {
        public_key(&t.recipient)?;
        integer(&t.lamports, Some("18446744073709551615"))?
    }
    action(
        json!({"request_id":p.request_id,"origin":p.origin,"network":"solana","action_type":"wallet_signature","account":p.account,"payload":{"transaction_base64":p.transaction_base64,"transaction_version":p.version,"transfers":p.transfers},"context":{"cluster":p.cluster}}),
    )
}
impl Client {
    pub fn review_transaction(&self, p: &SolanaPayment, cancel: &Cancellation) -> Result<Review> {
        self.review(&solana_action(p)?, cancel)
    }
}
pub fn review_and_sign_transaction<T>(
    p: &SolanaPayment,
    reviewer: impl FnOnce(&Action) -> Result<Review>,
    sign: impl FnOnce(&str, TransactionVersion) -> Result<T>,
    cancel: &Cancellation,
) -> Result<(Review, T)> {
    review_and_execute(
        &solana_action(p)?,
        reviewer,
        |a, _| {
            let version = serde_json::from_value(a.payload["transaction_version"].clone())
                .map_err(|_| invalid("Invalid version."))?;
            sign(
                a.payload["transaction_base64"]
                    .as_str()
                    .ok_or_else(|| invalid("Missing transaction."))?,
                version,
            )
        },
        cancel,
    )
}
