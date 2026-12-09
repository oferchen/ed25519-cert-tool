//! First-principles Ed25519 X.509 certificate verifier, mathematical invariant prover,
//! and cryptographic risk auditor.

mod cli;

use clap::Parser;
use cli::{Cli, Commands};
use ed25519_cert_tool::cert;
use ed25519_cert_tool::curve::ExtendedPoint;
use ed25519_cert_tool::ed25519::{Ed25519Scheme, Signature, SignatureScheme, SigningKey};
use ed25519_cert_tool::error::{CryptoError, Result};
use ed25519_cert_tool::math::subgroup_order;
use ed25519_cert_tool::simd;

fn decode_fixed<const N: usize>(hex_str: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(hex_str)?;
    let len = bytes.len();
    bytes.try_into().map_err(|_| CryptoError::InvalidLength {
        expected: N,
        actual: len,
    })
}

fn run(cli: Cli) -> Result<()> {
    let scheme = Ed25519Scheme::default();

    match cli.command {
        Commands::ProveMath => {
            let base = ExtendedPoint::base_point();
            assert!(base.is_on_curve(), "Base point B must lie on curve");
            assert!(
                base.scalar_mul_biguint(subgroup_order()).is_identity(),
                "[l]B must equal identity O"
            );
            let roundtrip = ExtendedPoint::decode(&base.encode())?;
            assert_eq!(base, roundtrip, "Encode/decode round-trip must match");
            println!(
                "PASS: B in E(F_p), [l]B == O, and RFC 8032 compression verified (simd={}).",
                simd::active_backend()
            );
        }

        Commands::Sign {
            seed_file,
            message,
            message_file,
        } => {
            let raw = std::fs::read(&seed_file)?;
            let seed: [u8; 32] = if raw.len() == 32 {
                raw.try_into().expect("32 bytes")
            } else {
                let text = std::str::from_utf8(&raw)
                    .map_err(|e| CryptoError::X509Parse(e.to_string()))?
                    .trim();
                decode_fixed::<32>(text)?
            };
            let payload: Vec<u8> = match (message, message_file) {
                (Some(msg), None) => msg.into_bytes(),
                (None, Some(path)) => {
                    if path.as_os_str() == "-" {
                        use std::io::Read;
                        let mut buf = Vec::new();
                        std::io::stdin().read_to_end(&mut buf)?;
                        buf
                    } else {
                        std::fs::read(&path)?
                    }
                }
                _ => {
                    return Err(CryptoError::X509Parse(
                        "provide either --message or --message-file".into(),
                    ))
                }
            };
            let signing_key = SigningKey::from_bytes(&seed);
            let sig = signing_key.sign(&payload);

            println!(
                "pubkey_hex: {}",
                hex::encode(signing_key.verifying_key_bytes())
            );
            println!("sig_hex:    {}", hex::encode(sig.to_bytes()));
        }

        Commands::Verify {
            pubkey_hex,
            sig_hex,
            message,
        } => {
            let pub_bytes = decode_fixed::<32>(&pubkey_hex)?;
            let sig_bytes = decode_fixed::<64>(&sig_hex)?;

            let pub_key = ExtendedPoint::decode(&pub_bytes)?;
            let sig = Signature::from_bytes(&sig_bytes)?;

            let valid = scheme.verify(&pub_key, message.as_bytes(), &sig);
            println!("signature_valid: {valid}");
            if !valid {
                return Err(CryptoError::VerificationFailed);
            }
        }

        Commands::VerifyCert { cert, issuer } => {
            let certs = cert::load_certificates(&cert)?;
            let target = &certs[0];

            let issuer_key = match issuer {
                Some(issuer_path) => cert::load_certificates(&issuer_path)?[0].public_key,
                None => target.public_key,
            };

            let valid = target.verify_with_issuer(&scheme, &issuer_key);
            println!("subject:         {}", target.subject);
            println!("issuer:          {}", target.issuer);
            println!("is_ca:           {}", target.is_ca);
            println!("signature_valid: {valid}");
            if !valid {
                return Err(CryptoError::VerificationFailed);
            }
        }

        Commands::VerifyChain { bundle } => {
            let chain = cert::load_certificates(&bundle)?;
            cert::verify_chain(&scheme, &chain)?;
            println!(
                "PASS: verified Ed25519 chain ({} certificates).",
                chain.len()
            );
            for (i, c) in chain.iter().enumerate() {
                println!("  [{i}] {} (CA={})", c.subject, c.is_ca);
            }
        }

        Commands::Audit { cert } => {
            let ders = cert::load_der_blocks(&cert)?;
            let reports = cert::audit_der_batch(&ders)?;
            for (i, report) in reports.iter().enumerate() {
                println!(
                    "[{i}] {} (CA={})\n    issuer:  {}\n    sig:     {} ({})\n    pubkey:  {} / {} ({} bits, pk_validated={})\n    tier:    {:?}\n    margins: classical={} bits | quantum={:?} | sig_verified={}\n    note:    {}\n    action:  {}",
                    report.subject,
                    report.is_ca,
                    report.issuer,
                    report.sig_alg_name,
                    report.sig_oid,
                    report.pk_alg_name,
                    report.pk_oid,
                    report.pk_bits,
                    report.pk_encoding_validated,
                    report.tier,
                    report
                        .classical_rho_bits
                        .map_or_else(|| "n/a".to_string(), |b| b.to_string()),
                    report.quantum_resistance,
                    report.signature_verified,
                    report.note,
                    report.recommendation,
                );
            }
        }
    }

    Ok(())
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base_point_invariants() {
        let base = ExtendedPoint::base_point();
        assert!(base.is_on_curve());
        assert!(base.scalar_mul_biguint(subgroup_order()).is_identity());
        let decoded = ExtendedPoint::decode(&base.encode()).unwrap();
        assert_eq!(base, decoded);
    }

    #[test]
    fn test_sign_and_verify_roundtrip() {
        let scheme = Ed25519Scheme::default();
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let pub_key = signing_key.public_key();
        let msg = b"DER-encoded X.509 tbsCertificate";

        let sig = signing_key.sign(msg);
        assert!(scheme.verify(&pub_key, msg, &sig));
        assert!(!scheme.verify(&pub_key, b"tampered", &sig));
    }

    #[test]
    fn test_decode_fixed_and_cli_commands() {
        assert!(matches!(
            decode_fixed::<32>("zzzz"),
            Err(CryptoError::InvalidHex(_))
        ));
        assert!(matches!(
            decode_fixed::<32>("0102"),
            Err(CryptoError::InvalidLength {
                expected: 32,
                actual: 2
            })
        ));

        // ProveMath
        run(Cli {
            command: Commands::ProveMath,
        })
        .unwrap();

        // Sign & Verify via seed file (no CLI secret exposure)
        let dir = std::env::temp_dir();
        let seed_path = dir.join("ed25519_cli_seed.hex");
        let seed_bytes = [7u8; 32];
        std::fs::write(&seed_path, hex::encode(seed_bytes)).unwrap();
        run(Cli {
            command: Commands::Sign {
                seed_file: seed_path.clone(),
                message: Some("hello".to_string()),
                message_file: None,
            },
        })
        .unwrap();
        let msg_path = dir.join("ed25519_cli_msg.bin");
        std::fs::write(&msg_path, b"hello").unwrap();
        run(Cli {
            command: Commands::Sign {
                seed_file: seed_path.clone(),
                message: None,
                message_file: Some(msg_path.clone()),
            },
        })
        .unwrap();
        let _ = std::fs::remove_file(&msg_path);
        let _ = std::fs::remove_file(&seed_path);

        let root_sk = SigningKey::from_bytes(&seed_bytes);
        let pub_hex = hex::encode(root_sk.verifying_key_bytes());
        let sig_hex = hex::encode(root_sk.sign(b"hello").to_bytes());

        run(Cli {
            command: Commands::Verify {
                pubkey_hex: pub_hex.clone(),
                sig_hex: sig_hex.clone(),
                message: "hello".to_string(),
            },
        })
        .unwrap();

        assert!(matches!(
            run(Cli {
                command: Commands::Verify {
                    pubkey_hex: pub_hex,
                    sig_hex,
                    message: "tampered".to_string(),
                },
            }),
            Err(CryptoError::VerificationFailed)
        ));

        // VerifyCert, VerifyChain, Audit
        let tlv = |tag: u8, val: &[u8]| -> Vec<u8> {
            let mut out = vec![tag];
            if val.len() < 128 {
                out.push(val.len() as u8);
            } else {
                out.push(0x81);
                out.push(val.len() as u8);
            }
            out.extend_from_slice(val);
            out
        };
        let bit_str = |b: &[u8]| -> Vec<u8> { tlv(0x03, &[&[0x00], b].concat()) };
        let build_cert = |cn: &str, issuer_cn: &str, is_ca: bool, pub_k: &[u8]| -> Vec<u8> {
            let oid_ed = tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70]));
            let name = |s: &str| {
                tlv(
                    0x30,
                    &tlv(
                        0x31,
                        &tlv(
                            0x30,
                            &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, s.as_bytes())].concat(),
                        ),
                    ),
                )
            };
            let validity = tlv(
                0x30,
                &[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")].concat(),
            );
            let spki = tlv(0x30, &[oid_ed.clone(), bit_str(pub_k)].concat());
            let mut parts = vec![
                tlv(0xa0, &tlv(0x02, &[0x02])),
                tlv(0x02, &[0x01]),
                oid_ed.clone(),
                name(issuer_cn),
                validity,
                name(cn),
                spki,
            ];
            if is_ca {
                let bc = tlv(0x30, &tlv(0x01, &[0xff]));
                let ext = tlv(
                    0x30,
                    &[
                        tlv(0x06, &[0x55, 0x1d, 0x13]),
                        tlv(0x01, &[0xff]),
                        tlv(0x04, &bc),
                    ]
                    .concat(),
                );
                parts.push(tlv(0xa3, &tlv(0x30, &ext)));
            }
            let tbs = tlv(0x30, &parts.concat());
            let sig = root_sk.sign(&tbs).to_bytes();
            tlv(0x30, &[tbs, oid_ed, bit_str(&sig)].concat())
        };

        let root_pub = root_sk.verifying_key_bytes();
        let root_der = build_cert("RootCA", "RootCA", true, &root_pub);
        let leaf_sk = SigningKey::from_bytes(&[8u8; 32]);
        let leaf_pub = leaf_sk.verifying_key_bytes();
        let leaf_der = build_cert("Leaf", "RootCA", false, &leaf_pub);

        let dir = std::env::temp_dir();
        let root_path = dir.join("ed25519_cli_root.der");
        let leaf_path = dir.join("ed25519_cli_leaf.der");
        let chain_path = dir.join("ed25519_cli_chain.pem");
        std::fs::write(&root_path, &root_der).unwrap();
        std::fs::write(&leaf_path, &leaf_der).unwrap();
        let chain_pem = format!(
            "{}{}",
            pem::encode(&pem::Pem::new("CERTIFICATE", leaf_der)),
            pem::encode(&pem::Pem::new("CERTIFICATE", root_der))
        );
        std::fs::write(&chain_path, chain_pem.as_bytes()).unwrap();

        run(Cli {
            command: Commands::VerifyCert {
                cert: root_path.clone(),
                issuer: None,
            },
        })
        .unwrap();
        run(Cli {
            command: Commands::VerifyCert {
                cert: leaf_path.clone(),
                issuer: Some(root_path.clone()),
            },
        })
        .unwrap();
        assert!(matches!(
            run(Cli {
                command: Commands::VerifyCert {
                    cert: leaf_path.clone(),
                    issuer: None,
                },
            }),
            Err(CryptoError::VerificationFailed)
        ));
        run(Cli {
            command: Commands::VerifyChain {
                bundle: chain_path.clone(),
            },
        })
        .unwrap();
        run(Cli {
            command: Commands::Audit {
                cert: chain_path.clone(),
            },
        })
        .unwrap();

        let _ = std::fs::remove_file(&root_path);
        let _ = std::fs::remove_file(&leaf_path);
        let _ = std::fs::remove_file(&chain_path);
    }
}
