//! X.509 certificate parsing, Ed25519 chain verification (RFC 8410), and PQC/ECDLP risk auditing.

use crate::curve::ExtendedPoint;
use crate::ed25519::{Signature, SignatureScheme};
use crate::error::{CryptoError, Result};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use x509_parser::parse_x509_certificate;

/// RFC 8410 OID for id-Ed25519.
pub const OID_ED25519: &str = "1.3.101.112";

/// Maximum accepted DER/PEM input size (1 MiB) to bound parser memory/CPU.
pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
/// Maximum number of certificates in a single PEM bundle.
pub const MAX_BUNDLE_CERTS: usize = 256;

#[derive(Debug)]
pub struct Ed25519Cert {
    pub subject: String,
    pub issuer: String,
    pub raw_subject: Vec<u8>,
    pub raw_issuer: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
    pub path_len_constraint: Option<u32>,
    pub is_self_issued: bool,
    pub is_self_signed: bool,
    pub tbs_der: Vec<u8>,
    pub public_key: ExtendedPoint,
    pub signature: Signature,
}

impl Ed25519Cert {
    pub fn from_der(der: &[u8]) -> Result<Self> {
        if der.len() > MAX_INPUT_BYTES {
            return Err(CryptoError::X509Parse(format!(
                "DER certificate exceeds {MAX_INPUT_BYTES} byte limit"
            )));
        }

        let (rem, x509) =
            parse_x509_certificate(der).map_err(|e| CryptoError::X509Parse(e.to_string()))?;
        if !rem.is_empty() {
            return Err(CryptoError::X509Parse(format!(
                "trailing {} bytes after DER certificate",
                rem.len()
            )));
        }

        let sig_oid = x509.signature_algorithm.algorithm.to_id_string();
        if sig_oid != OID_ED25519 {
            return Err(CryptoError::UnsupportedOid { oid: sig_oid });
        }
        if x509.signature_algorithm.parameters.is_some()
            || x509.tbs_certificate.signature.parameters.is_some()
        {
            return Err(CryptoError::X509Parse(
                "RFC 8410 requires absent parameters on Ed25519 signatureAlgorithm".into(),
            ));
        }
        if x509.tbs_certificate.signature.algorithm != x509.signature_algorithm.algorithm {
            return Err(CryptoError::X509Parse(
                "inner TBS signature algorithm does not match outer signatureAlgorithm".into(),
            ));
        }

        let pk_oid = x509.public_key().algorithm.algorithm.to_id_string();
        if pk_oid != OID_ED25519 {
            return Err(CryptoError::UnsupportedOid { oid: pk_oid });
        }
        if x509.public_key().algorithm.parameters.is_some() {
            return Err(CryptoError::X509Parse(
                "RFC 8410 requires absent parameters on Ed25519 subjectPublicKeyInfo".into(),
            ));
        }

        if x509.public_key().subject_public_key.unused_bits != 0 {
            return Err(CryptoError::X509Parse(
                "non-zero unused bits in Ed25519 subjectPublicKey".into(),
            ));
        }
        let pk_raw = x509.public_key().subject_public_key.data.as_ref();
        let pk_bytes: [u8; 32] = pk_raw.try_into().map_err(|_| CryptoError::InvalidLength {
            expected: 32,
            actual: pk_raw.len(),
        })?;
        let public_key = ExtendedPoint::decode(&pk_bytes)?;

        if x509.signature_value.unused_bits != 0 {
            return Err(CryptoError::X509Parse(
                "non-zero unused bits in Ed25519 signatureValue".into(),
            ));
        }
        let sig_raw = x509.signature_value.data.as_ref();
        let sig_bytes: [u8; 64] = sig_raw.try_into().map_err(|_| CryptoError::InvalidLength {
            expected: 64,
            actual: sig_raw.len(),
        })?;
        let signature = Signature::from_bytes(&sig_bytes)?;

        let subject = x509.subject().to_string();
        let issuer = x509.issuer().to_string();
        let raw_subject = x509.subject().as_raw().to_vec();
        let raw_issuer = x509.issuer().as_raw().to_vec();
        let validity = x509.validity();
        let path_len_constraint = x509
            .basic_constraints()
            .map_err(|e| CryptoError::X509Parse(format!("malformed BasicConstraints: {e}")))?
            .and_then(|ext| ext.value.path_len_constraint);

        let is_self_issued = raw_subject == raw_issuer;
        Ok(Self {
            is_self_issued,
            is_self_signed: is_self_issued,
            subject,
            issuer,
            raw_subject,
            raw_issuer,
            not_before: validity.not_before.timestamp(),
            not_after: validity.not_after.timestamp(),
            is_ca: x509.is_ca(),
            path_len_constraint,
            tbs_der: x509.tbs_certificate.as_ref().to_vec(),
            public_key,
            signature,
        })
    }

    pub fn verify_with_issuer<S: SignatureScheme>(
        &self,
        scheme: &S,
        issuer_key: &ExtendedPoint,
    ) -> bool {
        scheme.verify(issuer_key, &self.tbs_der, &self.signature)
    }
}

pub fn load_der_blocks(path: &Path) -> Result<Vec<Vec<u8>>> {
    let meta = fs::metadata(path)?;
    if meta.len() as usize > MAX_INPUT_BYTES {
        return Err(CryptoError::X509Parse(format!(
            "input file exceeds {MAX_INPUT_BYTES} byte limit"
        )));
    }
    let raw = fs::read(path)?;
    if raw.windows(11).any(|w| w == b"-----BEGIN ") {
        let blocks = pem::parse_many(&raw).map_err(|e| CryptoError::X509Parse(e.to_string()))?;
        let ders: Vec<Vec<u8>> = blocks
            .into_iter()
            .filter(|b| b.tag() == "CERTIFICATE")
            .take(MAX_BUNDLE_CERTS + 1)
            .map(|b| b.into_contents())
            .collect();
        if ders.is_empty() {
            return Err(CryptoError::EmptyBundle);
        }
        if ders.len() > MAX_BUNDLE_CERTS {
            return Err(CryptoError::X509Parse(format!(
                "PEM bundle exceeds {MAX_BUNDLE_CERTS} certificate limit"
            )));
        }
        Ok(ders)
    } else {
        Ok(vec![raw])
    }
}

pub fn load_certificates(path: &Path) -> Result<Vec<Ed25519Cert>> {
    load_der_blocks(path)?
        .iter()
        .map(|der| Ed25519Cert::from_der(der))
        .collect()
}

/// Verifies an Ed25519 certificate chain at the current system time.
pub fn verify_chain<S: SignatureScheme>(scheme: &S, chain: &[Ed25519Cert]) -> Result<()> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    verify_chain_at(scheme, chain, now_unix)
}

/// Explicit trust anchor (pinned root subject and public key).
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    pub subject: String,
    pub raw_subject: Vec<u8>,
    pub public_key: ExtendedPoint,
}

impl TrustAnchor {
    pub fn from_cert(cert: &Ed25519Cert) -> Self {
        Self {
            subject: cert.subject.clone(),
            raw_subject: cert.raw_subject.clone(),
            public_key: cert.public_key,
        }
    }
}

/// Verifies an Ed25519 certificate chain at `now_unix` against an explicit `TrustAnchor`.
pub fn verify_chain_with_anchor<S: SignatureScheme>(
    scheme: &S,
    chain: &[Ed25519Cert],
    anchor: &TrustAnchor,
    now_unix: i64,
) -> Result<()> {
    verify_chain_at(scheme, chain, now_unix)?;
    let root = chain.last().expect("non-empty chain");
    if root.raw_subject != anchor.raw_subject || root.public_key != anchor.public_key {
        return Err(CryptoError::ChainVerificationFailed {
            index: chain.len() - 1,
            subject: root.subject.clone(),
            reason: format!(
                "terminal root does not match trust anchor '{}'",
                anchor.subject
            ),
        });
    }
    Ok(())
}

/// Verifies an Ed25519 certificate chain at `now_unix` (validity, DN matching, CA/pathlen, signatures).
pub fn verify_chain_at<S: SignatureScheme>(
    scheme: &S,
    chain: &[Ed25519Cert],
    now_unix: i64,
) -> Result<()> {
    if chain.is_empty() {
        return Err(CryptoError::EmptyBundle);
    }

    for (i, cert) in chain.iter().enumerate() {
        if now_unix < cert.not_before || now_unix > cert.not_after {
            return Err(CryptoError::ChainVerificationFailed {
                index: i,
                subject: cert.subject.clone(),
                reason: "certificate expired or not yet valid".into(),
            });
        }

        if i + 1 < chain.len() {
            let issuer = &chain[i + 1];
            if cert.raw_issuer != issuer.raw_subject {
                return Err(CryptoError::ChainVerificationFailed {
                    index: i,
                    subject: cert.subject.clone(),
                    reason: format!(
                        "issuer DN '{}' does not match '{}'",
                        cert.issuer, issuer.subject
                    ),
                });
            }
            if !issuer.is_ca {
                return Err(CryptoError::ChainVerificationFailed {
                    index: i,
                    subject: cert.subject.clone(),
                    reason: format!("issuer '{}' is not a CA", issuer.subject),
                });
            }
            // RFC 5280 Section 6.1.4(k)/(l): count non-self-issued intermediate CA certs below `issuer`.
            let intermediate_cas = chain[1..=i]
                .iter()
                .filter(|c| c.is_ca && !c.is_self_issued)
                .count() as u32;
            if let Some(max_len) = issuer.path_len_constraint {
                if intermediate_cas > max_len {
                    return Err(CryptoError::ChainVerificationFailed {
                        index: i,
                        subject: cert.subject.clone(),
                        reason: format!(
                            "pathLenConstraint ({max_len}) exceeded by {intermediate_cas} intermediate CAs"
                        ),
                    });
                }
            }
            if !cert.verify_with_issuer(scheme, &issuer.public_key) {
                return Err(CryptoError::ChainVerificationFailed {
                    index: i,
                    subject: cert.subject.clone(),
                    reason: "invalid Ed25519 signature".into(),
                });
            }
        } else if !cert.is_self_signed {
            return Err(CryptoError::ChainVerificationFailed {
                index: i,
                subject: cert.subject.clone(),
                reason: "terminal certificate is not self-signed; cannot verify without an explicit trust anchor".into(),
            });
        } else if !cert.is_ca {
            return Err(CryptoError::ChainVerificationFailed {
                index: i,
                subject: cert.subject.clone(),
                reason: "terminal self-signed certificate is not a CA (CA:FALSE)".into(),
            });
        } else if !cert.verify_with_issuer(scheme, &cert.public_key) {
            return Err(CryptoError::ChainVerificationFailed {
                index: i,
                subject: cert.subject.clone(),
                reason: "invalid self-signed root signature".into(),
            });
        }
    }

    Ok(())
}

/// Three-state quantum resistance classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuantumResistance {
    Vulnerable,
    Resistant,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskTier {
    CriticalWeakOrBroken,
    HighRisk256BitEcc,
    InterimSafeEcc,
    PostQuantumSafe,
    Other,
}

#[derive(Debug)]
pub struct AuditReport {
    pub subject: String,
    pub issuer: String,
    pub is_ca: bool,
    pub sig_oid: String,
    pub sig_alg_name: &'static str,
    pub pk_oid: String,
    pub pk_alg_name: &'static str,
    pub pk_curve_oid: Option<String>,
    pub pk_bits: usize,
    pub pk_classical_bits: Option<u32>,
    pub tier: RiskTier,
    pub classical_rho_bits: Option<u32>,
    pub hypothetical_sub_sqrt_bits: Option<u32>,
    pub quantum_resistance: QuantumResistance,
    pub pk_encoding_validated: bool,
    pub signature_verified: bool,
    pub recommendation: &'static str,
    pub note: &'static str,
}

struct OidProfile {
    name: &'static str,
    tier: RiskTier,
    classical_rho_bits: Option<u32>,
    hypothetical_sub_sqrt_bits: Option<u32>,
    quantum_resistance: QuantumResistance,
    recommendation: &'static str,
    note: &'static str,
}

fn classify_pk_alg(pk_oid: &str, curve_oid: Option<&str>) -> &'static str {
    match pk_oid {
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.10045.2.1" => match curve_oid {
            Some("1.2.840.10045.3.1.7") => "EC-P256",
            Some("1.3.132.0.34") => "EC-P384",
            Some("1.3.132.0.35") => "EC-P521",
            _ => "EC-UnknownCurve",
        },
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => {
            "ML-DSA"
        }
        _ => "Unknown",
    }
}

fn classify_oid(oid: &str, rsa_bits: Option<usize>) -> OidProfile {
    match oid {
        "1.3.101.112" => OidProfile {
            name: "Ed25519",
            tier: RiskTier::HighRisk256BitEcc,
            classical_rho_bits: Some(126),
            hypothetical_sub_sqrt_bits: Some(84),
            quantum_resistance: QuantumResistance::Vulnerable,
            recommendation: "Migrate to FIPS 204 ML-DSA (or P-384/Ed448 interim)",
            note: "Ed25519 (~2^252): ~2^126 generic Omega(n^1/2) classical; broken by Shor",
        },
        "1.2.840.10045.4.3.2" => OidProfile {
            name: "ECDSA-SHA256",
            tier: RiskTier::HighRisk256BitEcc,
            classical_rho_bits: Some(128),
            hypothetical_sub_sqrt_bits: Some(85),
            quantum_resistance: QuantumResistance::Vulnerable,
            recommendation: "Migrate to FIPS 204 ML-DSA (or P-384 interim)",
            note: "ECDSA-SHA256 (inspect spki curve OID): ~2^128 classical; broken by Shor",
        },
        "1.2.840.10045.4.3.3" => OidProfile {
            name: "ECDSA-SHA384",
            tier: RiskTier::InterimSafeEcc,
            classical_rho_bits: Some(192),
            hypothetical_sub_sqrt_bits: Some(128),
            quantum_resistance: QuantumResistance::Vulnerable,
            recommendation: "Acceptable interim classical margin; plan migration to ML-DSA",
            note: "ECDSA-SHA384 (~2^384): >= 128-bit classical margin; broken by Shor",
        },
        "1.2.840.10045.4.3.4" => OidProfile {
            name: "ECDSA-SHA512",
            tier: RiskTier::InterimSafeEcc,
            classical_rho_bits: Some(260),
            hypothetical_sub_sqrt_bits: Some(173),
            quantum_resistance: QuantumResistance::Vulnerable,
            recommendation: "Acceptable interim classical margin; plan migration to ML-DSA",
            note: "ECDSA-SHA512 (~2^521): >= 128-bit classical margin; broken by Shor",
        },
        "1.3.101.113" => OidProfile {
            name: "Ed448",
            tier: RiskTier::InterimSafeEcc,
            classical_rho_bits: Some(223),
            hypothetical_sub_sqrt_bits: Some(149),
            quantum_resistance: QuantumResistance::Vulnerable,
            recommendation: "Acceptable interim classical margin; plan migration to ML-DSA",
            note: "Ed448 (~2^446): >= 128-bit classical margin; broken by Shor",
        },
        "1.2.840.10045.4.3.1" => OidProfile {
            name: "ECDSA-SHA224",
            tier: RiskTier::HighRisk256BitEcc,
            classical_rho_bits: Some(112),
            hypothetical_sub_sqrt_bits: None,
            quantum_resistance: QuantumResistance::Vulnerable,
            recommendation: "Migrate to SHA-256/384 or FIPS 204 ML-DSA",
            note: "ECDSA-with-SHA224: 112-bit hash collision resistance; broken by Shor",
        },
        "1.2.840.113549.1.1.5" | "1.2.840.113549.1.1.4" => OidProfile {
            name: "Legacy-SHA1/MD5",
            tier: RiskTier::CriticalWeakOrBroken,
            classical_rho_bits: Some(63),
            hypothetical_sub_sqrt_bits: None,
            quantum_resistance: QuantumResistance::Vulnerable,
            recommendation: "Revoke/replace immediately; SHA-1/MD5 signatures are collision-broken",
            note: "Deprecated hash (MD5/SHA-1) vulnerable to practical collision attacks",
        },
        "1.2.840.113549.1.1.11"
        | "1.2.840.113549.1.1.12"
        | "1.2.840.113549.1.1.13"
        | "1.2.840.113549.1.1.10" => match rsa_bits {
            None => OidProfile {
                name: "RSA-UnknownIssuerSize",
                tier: RiskTier::Other,
                classical_rho_bits: None,
                hypothetical_sub_sqrt_bits: None,
                quantum_resistance: QuantumResistance::Vulnerable,
                recommendation: "Inspect issuer certificate to determine RSA modulus size",
                note: "RSA signature; issuer modulus size unknown without issuer certificate",
            },
            Some(bits) if bits < 2048 => OidProfile {
                name: "RSA-Weak",
                tier: RiskTier::CriticalWeakOrBroken,
                classical_rho_bits: Some(80),
                hypothetical_sub_sqrt_bits: None,
                quantum_resistance: QuantumResistance::Vulnerable,
                recommendation: "Revoke/replace immediately; RSA < 2048 bits is factorable",
                note: "RSA modulus < 2048 bits fails minimum classical security requirements",
            },
            Some(bits) if bits < 3072 => OidProfile {
                name: "RSA-2048",
                tier: RiskTier::HighRisk256BitEcc,
                classical_rho_bits: Some(112),
                hypothetical_sub_sqrt_bits: None,
                quantum_resistance: QuantumResistance::Vulnerable,
                recommendation: "Migrate to FIPS 204 ML-DSA (or RSA >= 3072 interim)",
                note: "RSA-2048 provides ~112-bit NFS classical security; broken by Shor",
            },
            Some(_) => OidProfile {
                name: "RSA-3072+",
                tier: RiskTier::InterimSafeEcc,
                classical_rho_bits: Some(128),
                hypothetical_sub_sqrt_bits: None,
                quantum_resistance: QuantumResistance::Vulnerable,
                recommendation: "Acceptable interim classical margin; plan migration to ML-DSA",
                note: "RSA >= 3072 provides >= 128-bit NFS classical security; broken by Shor",
            },
        },
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => {
            OidProfile {
                name: "FIPS-204-ML-DSA",
                tier: RiskTier::PostQuantumSafe,
                classical_rho_bits: Some(128),
                hypothetical_sub_sqrt_bits: None,
                quantum_resistance: QuantumResistance::Resistant,
                recommendation: "Recognized ML-DSA OID; verify key/signature parameters with a PQC validator",
                note: "Recognized FIPS 204 ML-DSA OID; key/signature cryptographic validation not performed",
            }
        }
        _ => OidProfile {
            name: "Unknown",
            tier: RiskTier::Other,
            classical_rho_bits: None,
            hypothetical_sub_sqrt_bits: None,
            quantum_resistance: QuantumResistance::Unknown,
            recommendation: "Review OID and key parameters manually",
            note: "Unrecognized OID; quantum resistance unknown, review manually",
        },
    }
}

pub fn audit_der(der: &[u8]) -> Result<AuditReport> {
    if der.len() > MAX_INPUT_BYTES {
        return Err(CryptoError::X509Parse(format!(
            "DER certificate exceeds {MAX_INPUT_BYTES} byte limit"
        )));
    }
    let (rem, x509) =
        parse_x509_certificate(der).map_err(|e| CryptoError::X509Parse(e.to_string()))?;
    if !rem.is_empty() {
        return Err(CryptoError::X509Parse(format!(
            "trailing {} bytes after DER certificate",
            rem.len()
        )));
    }

    let sig_oid = x509.signature_algorithm.algorithm.to_id_string();
    let spki = x509.public_key();
    let pk_oid = spki.algorithm.algorithm.to_id_string();
    let pk_curve_oid = spki
        .algorithm
        .parameters()
        .and_then(|p| p.as_oid().ok())
        .map(|oid| oid.to_id_string());

    let rsa_bits = match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => Some(rsa.key_size()),
        _ => None,
    };
    let pk_alg_name = classify_pk_alg(&pk_oid, pk_curve_oid.as_deref());
    let pk_bits = match pk_alg_name {
        "EC-P256" => 256,
        "EC-P384" => 384,
        "EC-P521" => 521,
        "Ed25519" => 256,
        "Ed448" => 448,
        _ => rsa_bits.unwrap_or_else(|| spki.subject_public_key.data.len() * 8),
    };
    let pk_classical_bits = match pk_alg_name {
        "EC-P256" => Some(128),
        "EC-P384" => Some(192),
        "EC-P521" => Some(260),
        "Ed25519" => Some(126),
        "Ed448" => Some(223),
        "RSA" => rsa_bits.map(|b| {
            if b < 2048 {
                80
            } else if b < 3072 {
                112
            } else {
                128
            }
        }),
        _ => None,
    };

    // Only attribute subject RSA modulus size to the signature if the cert is self-issued.
    let issuer_rsa_bits = if x509.subject().as_raw() == x509.issuer().as_raw() {
        rsa_bits
    } else {
        None
    };
    let profile = classify_oid(&sig_oid, issuer_rsa_bits);
    let pk_encoding_validated = if pk_oid == OID_ED25519 {
        spki.subject_public_key
            .data
            .as_ref()
            .try_into()
            .ok()
            .and_then(|b: [u8; 32]| ExtendedPoint::decode(&b).ok())
            .is_some()
    } else {
        false
    };

    Ok(AuditReport {
        subject: x509.subject().to_string(),
        issuer: x509.issuer().to_string(),
        is_ca: x509.is_ca(),
        sig_oid,
        sig_alg_name: profile.name,
        pk_oid,
        pk_alg_name,
        pk_curve_oid,
        pk_bits,
        pk_classical_bits,
        tier: profile.tier,
        classical_rho_bits: profile.classical_rho_bits,
        hypothetical_sub_sqrt_bits: profile.hypothetical_sub_sqrt_bits,
        quantum_resistance: profile.quantum_resistance,
        pk_encoding_validated,
        signature_verified: false,
        recommendation: profile.recommendation,
        note: profile.note,
    })
}

/// Audits a batch of DER-encoded certificates, parallelizing across CPU cores for large bundles.
pub fn audit_der_batch(ders: &[Vec<u8>]) -> Result<Vec<AuditReport>> {
    if ders.len() < 8 {
        return ders.iter().map(|d| audit_der(d)).collect();
    }

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .min(ders.len());
    let chunk_size = ders.len().div_ceil(threads);

    std::thread::scope(|s| {
        let handles: Vec<_> = ders
            .chunks(chunk_size)
            .map(|chunk| {
                s.spawn(move || {
                    chunk
                        .iter()
                        .map(|d| audit_der(d))
                        .collect::<Result<Vec<_>>>()
                })
            })
            .collect();

        let mut reports = Vec::with_capacity(ders.len());
        for handle in handles {
            reports.extend(handle.join().expect("audit worker panicked")?);
        }
        Ok(reports)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed25519::{Ed25519Scheme, SigningKey};

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = val.len();
        if len < 128 {
            out.push(len as u8);
        } else if len < 256 {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
        der_tlv(0x30, &der_tlv(0x06, oid_bytes))
    }

    fn der_name(cn: &str) -> Vec<u8> {
        let atv = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x04, 0x03]),
                der_tlv(0x0c, cn.as_bytes()),
            ]
            .concat(),
        );
        der_tlv(0x30, &der_tlv(0x31, &atv))
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(bytes.len() + 1);
        v.push(0x00);
        v.extend_from_slice(bytes);
        der_tlv(0x03, &v)
    }

    fn build_test_cert_der(
        subject_cn: &str,
        issuer_cn: &str,
        is_ca: bool,
        sig_oid_bytes: &[u8],
        pk_oid_bytes: &[u8],
        pub_key_bytes: &[u8],
        signer_key: Option<&SigningKey>,
    ) -> Vec<u8> {
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02])); // v3
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_oid(sig_oid_bytes);
        let issuer = der_name(issuer_cn);
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"260101000000Z"),
                der_tlv(0x17, b"360101000000Z"),
            ]
            .concat(),
        );
        let subject = der_name(subject_cn);
        let spki = der_tlv(
            0x30,
            &[der_oid(pk_oid_bytes), der_bit_string(pub_key_bytes)].concat(),
        );

        let mut tbs_parts = vec![
            version,
            serial,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
        ];
        if is_ca {
            let bc_val = der_tlv(0x30, &der_tlv(0x01, &[0xff]));
            let bc_ext = der_tlv(
                0x30,
                &[
                    der_tlv(0x06, &[0x55, 0x1d, 0x13]),
                    der_tlv(0x01, &[0xff]),
                    der_tlv(0x04, &bc_val),
                ]
                .concat(),
            );
            let exts = der_tlv(0xa3, &der_tlv(0x30, &bc_ext));
            tbs_parts.push(exts);
        }

        let tbs_der = der_tlv(0x30, &tbs_parts.concat());
        let sig_bytes = match signer_key {
            Some(sk) => sk.sign(&tbs_der).to_bytes().to_vec(),
            None => vec![0u8; 64],
        };

        der_tlv(
            0x30,
            &[tbs_der, sig_alg, der_bit_string(&sig_bytes)].concat(),
        )
    }

    const OID_ED25519_BYTES: &[u8] = &[0x2b, 0x65, 0x70]; // 1.3.101.112
    const OID_P256_SHA256_BYTES: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

    #[test]
    fn test_classify_oid_tiers() {
        let ed = classify_oid("1.3.101.112", None);
        assert_eq!(ed.tier, RiskTier::HighRisk256BitEcc);
        assert_eq!(ed.classical_rho_bits, Some(126));
        assert_eq!(ed.hypothetical_sub_sqrt_bits, Some(84));
        assert_eq!(ed.quantum_resistance, QuantumResistance::Vulnerable);

        let p256 = classify_oid("1.2.840.10045.4.3.2", None);
        assert_eq!(p256.tier, RiskTier::HighRisk256BitEcc);

        let p384 = classify_oid("1.2.840.10045.4.3.3", None);
        assert_eq!(p384.tier, RiskTier::InterimSafeEcc);
        assert_eq!(p384.hypothetical_sub_sqrt_bits, Some(128));

        let p521 = classify_oid("1.2.840.10045.4.3.4", None);
        assert_eq!(p521.tier, RiskTier::InterimSafeEcc);

        let ed448 = classify_oid("1.3.101.113", None);
        assert_eq!(ed448.tier, RiskTier::InterimSafeEcc);

        let mldsa = classify_oid("2.16.840.1.101.3.4.3.17", None);
        assert_eq!(mldsa.tier, RiskTier::PostQuantumSafe);
        assert_eq!(mldsa.quantum_resistance, QuantumResistance::Resistant);

        let sha224 = classify_oid("1.2.840.10045.4.3.1", None);
        assert_eq!(sha224.name, "ECDSA-SHA224");
        assert_eq!(sha224.tier, RiskTier::HighRisk256BitEcc);

        let sha1 = classify_oid("1.2.840.113549.1.1.5", None);
        assert_eq!(sha1.name, "Legacy-SHA1/MD5");
        assert_eq!(sha1.tier, RiskTier::CriticalWeakOrBroken);

        let rsa_unknown = classify_oid("1.2.840.113549.1.1.11", None);
        assert_eq!(rsa_unknown.tier, RiskTier::Other);
        assert_eq!(rsa_unknown.name, "RSA-UnknownIssuerSize");
        let rsa_weak = classify_oid("1.2.840.113549.1.1.11", Some(1024));
        assert_eq!(rsa_weak.tier, RiskTier::CriticalWeakOrBroken);
        let rsa_2048 = classify_oid("1.2.840.113549.1.1.11", Some(2048));
        assert_eq!(rsa_2048.tier, RiskTier::HighRisk256BitEcc);
        let rsa_4096 = classify_oid("1.2.840.113549.1.1.11", Some(4096));
        assert_eq!(rsa_4096.tier, RiskTier::InterimSafeEcc);

        let other = classify_oid("1.2.3.4.5", None);
        assert_eq!(other.tier, RiskTier::Other);
        assert_eq!(other.quantum_resistance, QuantumResistance::Unknown);
        assert_eq!(
            classify_pk_alg("1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")),
            "EC-P256"
        );
    }

    #[test]
    fn test_cert_parsing_chain_and_audit() {
        let scheme = Ed25519Scheme::default();
        let root_sk = SigningKey::from_bytes(&[1u8; 32]);
        let root_pub = root_sk.verifying_key_bytes();
        let leaf_sk = SigningKey::from_bytes(&[2u8; 32]);
        let leaf_pub = leaf_sk.verifying_key_bytes();

        let root_der = build_test_cert_der(
            "RootCA",
            "RootCA",
            true,
            OID_ED25519_BYTES,
            OID_ED25519_BYTES,
            &root_pub,
            Some(&root_sk),
        );
        let leaf_der = build_test_cert_der(
            "Leaf",
            "RootCA",
            false,
            OID_ED25519_BYTES,
            OID_ED25519_BYTES,
            &leaf_pub,
            Some(&root_sk),
        );

        // Trailing DER bytes must be rejected
        let mut trailing = root_der.clone();
        trailing.push(0x00);
        assert!(matches!(
            Ed25519Cert::from_der(&trailing),
            Err(CryptoError::X509Parse(_))
        ));

        let root = Ed25519Cert::from_der(&root_der).unwrap();
        let leaf = Ed25519Cert::from_der(&leaf_der).unwrap();
        assert!(root.is_ca && root.is_self_signed);
        assert!(!leaf.is_ca && !leaf.is_self_signed);
        let anchor = TrustAnchor::from_cert(&root);
        assert!(verify_chain_with_anchor(&scheme, &[leaf, root], &anchor, 1_796_000_000).is_ok());

        // Mismatched trust anchor must fail
        let leaf_m = Ed25519Cert::from_der(&leaf_der).unwrap();
        let root_m = Ed25519Cert::from_der(&root_der).unwrap();
        let wrong_anchor = TrustAnchor::from_cert(&leaf_m);
        assert!(matches!(
            verify_chain_with_anchor(&scheme, &[leaf_m, root_m], &wrong_anchor, 1_796_000_000),
            Err(CryptoError::ChainVerificationFailed { .. })
        ));

        // Non-self-signed terminal cert must be rejected
        let standalone_leaf = Ed25519Cert::from_der(&leaf_der).unwrap();
        assert!(matches!(
            verify_chain(&scheme, &[standalone_leaf]),
            Err(CryptoError::ChainVerificationFailed { .. })
        ));

        // Audit DER
        let report = audit_der(&root_der).unwrap();
        assert_eq!(report.tier, RiskTier::HighRisk256BitEcc);
        assert_eq!(report.sig_alg_name, "Ed25519");
        assert_eq!(report.pk_bits, 256);

        // Chain error cases
        assert!(matches!(
            verify_chain(&scheme, &[]),
            Err(CryptoError::EmptyBundle)
        ));

        let non_ca_issuer = Ed25519Cert::from_der(&leaf_der).unwrap();
        let leaf2 = Ed25519Cert::from_der(&leaf_der).unwrap();
        assert!(matches!(
            verify_chain(&scheme, &[leaf2, non_ca_issuer]),
            Err(CryptoError::ChainVerificationFailed { .. })
        ));

        let bad_leaf_der = build_test_cert_der(
            "Leaf",
            "RootCA",
            false,
            OID_ED25519_BYTES,
            OID_ED25519_BYTES,
            &leaf_pub,
            Some(&leaf_sk), // wrong signer
        );
        let bad_leaf = Ed25519Cert::from_der(&bad_leaf_der).unwrap();
        let root2 = Ed25519Cert::from_der(&root_der).unwrap();
        assert!(matches!(
            verify_chain(&scheme, &[bad_leaf, root2]),
            Err(CryptoError::ChainVerificationFailed { .. })
        ));

        let bad_root_der = build_test_cert_der(
            "RootCA",
            "RootCA",
            true,
            OID_ED25519_BYTES,
            OID_ED25519_BYTES,
            &root_pub,
            Some(&leaf_sk), // wrong self-sig
        );
        let bad_root = Ed25519Cert::from_der(&bad_root_der).unwrap();
        assert!(matches!(
            verify_chain(&scheme, &[bad_root]),
            Err(CryptoError::ChainVerificationFailed { .. })
        ));

        // Unsupported OIDs and invalid lengths
        let bad_sig_oid = build_test_cert_der(
            "X",
            "X",
            false,
            OID_P256_SHA256_BYTES,
            OID_ED25519_BYTES,
            &leaf_pub,
            None,
        );
        assert!(matches!(
            Ed25519Cert::from_der(&bad_sig_oid),
            Err(CryptoError::UnsupportedOid { .. })
        ));

        let bad_pk_oid = build_test_cert_der(
            "X",
            "X",
            false,
            OID_ED25519_BYTES,
            OID_P256_SHA256_BYTES,
            &leaf_pub,
            None,
        );
        assert!(matches!(
            Ed25519Cert::from_der(&bad_pk_oid),
            Err(CryptoError::UnsupportedOid { .. })
        ));

        let bad_pk_len = build_test_cert_der(
            "X",
            "X",
            false,
            OID_ED25519_BYTES,
            OID_ED25519_BYTES,
            &[0u8; 16],
            None,
        );
        assert!(matches!(
            Ed25519Cert::from_der(&bad_pk_len),
            Err(CryptoError::InvalidLength {
                expected: 32,
                actual: 16
            })
        ));

        assert!(matches!(
            Ed25519Cert::from_der(&[0xff, 0x00]),
            Err(CryptoError::X509Parse(_))
        ));
    }

    #[test]
    fn test_pem_and_der_file_loading() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let pub_k = sk.verifying_key_bytes();
        let der = build_test_cert_der(
            "FileTest",
            "FileTest",
            true,
            OID_ED25519_BYTES,
            OID_ED25519_BYTES,
            &pub_k,
            Some(&sk),
        );

        let dir = std::env::temp_dir();
        let der_path = dir.join("ed25519_cert_tool_test.der");
        let pem_path = dir.join("ed25519_cert_tool_test.pem");
        let empty_pem_path = dir.join("ed25519_cert_tool_empty.pem");

        fs::write(&der_path, &der).unwrap();
        let pem_str = pem::encode(&pem::Pem::new("CERTIFICATE", der.clone()));
        fs::write(&pem_path, pem_str.as_bytes()).unwrap();
        let empty_pem = pem::encode(&pem::Pem::new("PRIVATE KEY", vec![1, 2, 3]));
        fs::write(&empty_pem_path, empty_pem.as_bytes()).unwrap();

        assert_eq!(load_certificates(&der_path).unwrap().len(), 1);
        assert_eq!(load_certificates(&pem_path).unwrap().len(), 1);
        assert!(matches!(
            load_der_blocks(&empty_pem_path),
            Err(CryptoError::EmptyBundle)
        ));

        let _ = fs::remove_file(&der_path);
        let _ = fs::remove_file(&pem_path);
        let _ = fs::remove_file(&empty_pem_path);
    }

    #[test]
    fn test_p256_multithreaded_fleet_audit_and_rejection() {
        const OID_EC_PUBLIC_KEY_BYTES: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
        let mut p256_uncompressed_pk = [0u8; 65];
        p256_uncompressed_pk[0] = 0x04;

        let fleet_ders: Vec<Vec<u8>> = (0..32)
            .map(|i| {
                let cn = format!("svc-{i}.p256.internal");
                build_test_cert_der(
                    &cn,
                    "Corp-P256-CA",
                    i == 0,
                    OID_P256_SHA256_BYTES,
                    OID_EC_PUBLIC_KEY_BYTES,
                    &p256_uncompressed_pk,
                    None,
                )
            })
            .collect();

        let workers = 4usize;
        let chunk_size = fleet_ders.len() / workers;

        std::thread::scope(|s| {
            let handles: Vec<_> = fleet_ders
                .chunks(chunk_size)
                .map(|chunk| {
                    s.spawn(move || {
                        for der in chunk {
                            let report = audit_der(der).expect("valid P-256 DER");
                            assert_eq!(report.sig_oid, "1.2.840.10045.4.3.2");
                            assert_eq!(report.sig_alg_name, "ECDSA-SHA256");
                            assert_eq!(report.pk_oid, "1.2.840.10045.2.1");
                            assert_eq!(report.pk_bits, 520);
                            assert_eq!(report.tier, RiskTier::HighRisk256BitEcc);
                            assert_eq!(report.classical_rho_bits, Some(128));
                            assert_eq!(report.hypothetical_sub_sqrt_bits, Some(85));
                            assert_eq!(report.quantum_resistance, QuantumResistance::Vulnerable);

                            // Strict Ed25519 parser must reject P-256 certificates
                            assert!(matches!(
                                Ed25519Cert::from_der(der),
                                Err(CryptoError::UnsupportedOid { ref oid }) if oid == "1.2.840.10045.4.3.2"
                            ));
                        }
                        chunk.len()
                    })
                })
                .collect();

            let total_audited: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
            assert_eq!(total_audited, 32);
        });
    }

    #[test]
    fn test_multithreaded_mixed_fleet_audit_and_ed25519_chain() {
        const OID_P384_SHA384_BYTES: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
        const OID_MLDSA44_BYTES: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
        const OID_SHA1_RSA_BYTES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];

        let scheme = Ed25519Scheme::default();
        let root_sk = SigningKey::from_bytes(&[11u8; 32]);
        let root_pub = root_sk.verifying_key_bytes();
        let leaf_sk = SigningKey::from_bytes(&[12u8; 32]);
        let leaf_pub = leaf_sk.verifying_key_bytes();

        let root_ed = build_test_cert_der(
            "EdRoot",
            "EdRoot",
            true,
            OID_ED25519_BYTES,
            OID_ED25519_BYTES,
            &root_pub,
            Some(&root_sk),
        );
        let leaf_ed = build_test_cert_der(
            "EdLeaf",
            "EdRoot",
            false,
            OID_ED25519_BYTES,
            OID_ED25519_BYTES,
            &leaf_pub,
            Some(&root_sk),
        );
        let p256_der = build_test_cert_der(
            "P256",
            "P256CA",
            false,
            OID_P256_SHA256_BYTES,
            OID_P256_SHA256_BYTES,
            &[0x04u8; 65],
            None,
        );
        let p384_der = build_test_cert_der(
            "P384",
            "P384CA",
            false,
            OID_P384_SHA384_BYTES,
            OID_P384_SHA384_BYTES,
            &[0x04u8; 97],
            None,
        );
        let mldsa_der = build_test_cert_der(
            "MLDSA",
            "PQCCA",
            false,
            OID_MLDSA44_BYTES,
            OID_MLDSA44_BYTES,
            &[0x01u8; 32],
            None,
        );
        let sha1_der = build_test_cert_der(
            "LegacySHA1",
            "LegacyCA",
            false,
            OID_SHA1_RSA_BYTES,
            OID_SHA1_RSA_BYTES,
            &[0x01u8; 32],
            None,
        );

        let mixed = vec![p256_der, leaf_ed.clone(), p384_der, mldsa_der, sha1_der];

        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for _ in 0..4 {
                let batch = &mixed;
                let leaf_ref = &leaf_ed;
                let root_ref = &root_ed;
                let scheme_ref = &scheme;
                handles.push(s.spawn(move || {
                    let mut counts = [0usize; 4]; // Critical, HighRisk, Interim, PQC
                    for der in batch {
                        match audit_der(der).unwrap().tier {
                            RiskTier::CriticalWeakOrBroken => counts[0] += 1,
                            RiskTier::HighRisk256BitEcc => counts[1] += 1,
                            RiskTier::InterimSafeEcc => counts[2] += 1,
                            RiskTier::PostQuantumSafe => counts[3] += 1,
                            RiskTier::Other => {}
                        }
                    }
                    let chain = vec![
                        Ed25519Cert::from_der(leaf_ref).unwrap(),
                        Ed25519Cert::from_der(root_ref).unwrap(),
                    ];
                    verify_chain(scheme_ref, &chain).unwrap();
                    counts
                }));
            }

            for h in handles {
                assert_eq!(h.join().unwrap(), [1, 2, 1, 1]);
            }
        });

        // Exercise parallel audit_der_batch (>= 8 certificates)
        let large_batch: Vec<Vec<u8>> = mixed.iter().cycle().take(16).cloned().collect();
        let reports = audit_der_batch(&large_batch).unwrap();
        assert_eq!(reports.len(), 16);

        // Phase 2 checks: expired certificate and issuer/subject DN mismatch
        let expired_root = Ed25519Cert::from_der(&root_ed).unwrap();
        let expired_leaf = Ed25519Cert::from_der(&leaf_ed).unwrap();
        assert!(matches!(
            verify_chain_at(&scheme, &[expired_leaf, expired_root], 4_000_000_000),
            Err(CryptoError::ChainVerificationFailed { .. })
        ));

        let wrong_issuer_leaf_der = build_test_cert_der(
            "EdLeaf",
            "DifferentCA",
            false,
            OID_ED25519_BYTES,
            OID_ED25519_BYTES,
            &leaf_pub,
            Some(&root_sk),
        );
        let wrong_issuer_leaf = Ed25519Cert::from_der(&wrong_issuer_leaf_der).unwrap();
        let valid_root = Ed25519Cert::from_der(&root_ed).unwrap();
        assert!(matches!(
            verify_chain(&scheme, &[wrong_issuer_leaf, valid_root]),
            Err(CryptoError::ChainVerificationFailed { .. })
        ));

        // Phase 2: pathLenConstraint = 0 must reject a chain with 1 intermediate CA
        let build_ca_with_pathlen =
            |cn: &str, issuer_cn: &str, pub_k: &[u8], sk: &SigningKey, max_len: u8| {
                let oid_ed = der_oid(OID_ED25519_BYTES);
                let spki = der_tlv(0x30, &[oid_ed.clone(), der_bit_string(pub_k)].concat());
                let bc_val = der_tlv(
                    0x30,
                    &[der_tlv(0x01, &[0xff]), der_tlv(0x02, &[max_len])].concat(),
                );
                let bc_ext = der_tlv(
                    0x30,
                    &[
                        der_tlv(0x06, &[0x55, 0x1d, 0x13]),
                        der_tlv(0x01, &[0xff]),
                        der_tlv(0x04, &bc_val),
                    ]
                    .concat(),
                );
                let validity = der_tlv(
                    0x30,
                    &[
                        der_tlv(0x17, b"260101000000Z"),
                        der_tlv(0x17, b"360101000000Z"),
                    ]
                    .concat(),
                );
                let tbs = der_tlv(
                    0x30,
                    &[
                        der_tlv(0xa0, &der_tlv(0x02, &[0x02])),
                        der_tlv(0x02, &[0x01]),
                        oid_ed.clone(),
                        der_name(issuer_cn),
                        validity,
                        der_name(cn),
                        spki,
                        der_tlv(0xa3, &der_tlv(0x30, &bc_ext)),
                    ]
                    .concat(),
                );
                let sig = sk.sign(&tbs).to_bytes();
                der_tlv(0x30, &[tbs, oid_ed, der_bit_string(&sig)].concat())
            };

        let inter_sk = SigningKey::from_bytes(&[3u8; 32]);
        let inter_pub = inter_sk.verifying_key_bytes();
        let root_pl0_der = build_ca_with_pathlen("RootPL0", "RootPL0", &root_pub, &root_sk, 0);
        let root_pl1_der = build_ca_with_pathlen("RootPL0", "RootPL0", &root_pub, &root_sk, 1);
        let inter_der = build_ca_with_pathlen("InterCA", "RootPL0", &inter_pub, &root_sk, 0);
        let end_der = build_test_cert_der(
            "EndEntity",
            "InterCA",
            false,
            OID_ED25519_BYTES,
            OID_ED25519_BYTES,
            &leaf_pub,
            Some(&inter_sk),
        );
        assert!(matches!(
            verify_chain(
                &scheme,
                &[
                    Ed25519Cert::from_der(&end_der).unwrap(),
                    Ed25519Cert::from_der(&inter_der).unwrap(),
                    Ed25519Cert::from_der(&root_pl0_der).unwrap(),
                ]
            ),
            Err(CryptoError::ChainVerificationFailed { .. })
        ));
        assert!(verify_chain(
            &scheme,
            &[
                Ed25519Cert::from_der(&end_der).unwrap(),
                Ed25519Cert::from_der(&inter_der).unwrap(),
                Ed25519Cert::from_der(&root_pl1_der).unwrap(),
            ]
        )
        .is_ok());
    }
}
