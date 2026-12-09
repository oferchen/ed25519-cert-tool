//! First-principles Ed25519 (RFC 8032 / RFC 8410) cryptography, X.509 verification,
//! and cryptographic risk auditing library.
//!
//! # Example
//!
//! ```
//! use ed25519_cert_tool::ed25519::{Ed25519Scheme, SignatureScheme, SigningKey};
//!
//! let signing_key = SigningKey::from_bytes(&[42u8; 32]);
//! let msg = b"RFC 8032 test payload";
//!
//! let sig = signing_key.sign(msg);
//! assert!(Ed25519Scheme::default().verify(&signing_key.public_key(), msg, &sig));
//! ```

#![allow(clippy::should_implement_trait)]

pub mod cert;
pub mod curve;
pub mod ed25519;
pub mod error;
pub mod math;
pub mod simd;
