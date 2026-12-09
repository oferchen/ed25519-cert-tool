//! Command-line interface definitions for `ed25519-cert-tool`.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "ed25519-cert-tool",
    version,
    about = "First-principles Ed25519 X.509 certificate verifier, math prover, and risk auditor"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Run mathematical invariants: B on curve, `[l]B == O`, RFC 8032 compression round-trip
    ProveMath,

    /// Sign a payload using a 32-byte RFC 8032 seed read from a file (raw 32 bytes or 64-char hex)
    Sign {
        #[arg(long)]
        seed_file: PathBuf,
        #[arg(
            long,
            conflicts_with = "message_file",
            required_unless_present = "message_file"
        )]
        message: Option<String>,
        #[arg(long, conflicts_with = "message", required_unless_present = "message")]
        message_file: Option<PathBuf>,
    },

    /// Verify a raw Ed25519 signature (64-byte hex) against a 32-byte public key (hex)
    Verify {
        #[arg(long)]
        pubkey_hex: String,
        #[arg(long)]
        sig_hex: String,
        #[arg(long)]
        message: String,
    },

    /// Verify a single Ed25519 X.509 certificate (PEM or DER). Omit --issuer for self-signed.
    VerifyCert {
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        issuer: Option<PathBuf>,
    },

    /// Verify an entire Ed25519 X.509 certificate chain bundle (PEM: leaf -> intermediate -> root)
    VerifyChain {
        #[arg(long)]
        bundle: PathBuf,
    },

    /// Audit any X.509 certificate (PEM/DER) against classical, O(n^{1/3}), and PQC risk tiers
    Audit {
        #[arg(long)]
        cert: PathBuf,
    },
}
