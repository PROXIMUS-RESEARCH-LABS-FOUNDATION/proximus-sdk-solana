//! Proximus solana SDK. Backend secrets only; configurable hosted or self-hosted API.
#[allow(dead_code)]
mod core;
mod solana;
pub use core::*;
pub use solana::*;

mod protection;
pub use protection::*;

mod payment;
pub use payment::*;
