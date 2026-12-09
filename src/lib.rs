//! First-principles Ed25519 (RFC 8032 / RFC 8410) cryptography, X.509 verification,
//! and cryptographic risk auditing library.
//!
//! # Example
//!
//! ```
//! use ed25519_cert_tool::ed25519::{Ed25519Scheme, SignatureScheme};
//! use ed25519_cert_tool::math::Scalar;
//!
//! let scheme = Ed25519Scheme::default();
//! let secret = Scalar::from_bytes_le_mod_order(&[42u8; 32]);
//! let public_key = scheme.public_key(&secret);
//! let msg = b"RFC 8032 test payload";
//!
//! let sig = scheme.sign(&secret, b"prefix", msg);
//! assert!(scheme.verify(&public_key, msg, &sig));
//! ```

#![allow(clippy::should_implement_trait)]

pub mod cert;
pub mod curve;
pub mod ed25519;
pub mod error;
pub mod math;
pub mod simd;
