//! Minimal DER/X.509 encoder used to mint an ephemeral self-signed Ed25519
//! certificate at startup.
//!
//! We deliberately avoid pulling a heavyweight X.509 builder: the certificate
//! never leaves the process, only needs to carry a valid Ed25519 public key and
//! a matching signature, and the client pins authentication to the TLS exporter
//! rather than to the certificate chain. Keeping the encoder local keeps the
//! dependency surface small and the build reproducible offline.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

/// OID 1.3.101.112 (Ed25519), DER-encoded content octets.
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// OID 2.5.4.3 (commonName), DER-encoded content octets.
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// One year, in seconds, used for the validity window.
const ONE_YEAR_SECS: i64 = 365 * 24 * 60 * 60;

/// A generated certificate and the private key that produced it.
#[derive(Clone)]
pub struct CertBundle {
    /// DER-encoded self-signed certificate.
    pub cert_der: Vec<u8>,
    /// DER-encoded PKCS#8 private key.
    pub key_der: Vec<u8>,
    /// Colon-separated SHA-256 fingerprint of `cert_der`.
    pub fingerprint: String,
    /// Unix timestamp of the start of the validity window.
    pub not_before_unix: i64,
    /// Unix timestamp of the end of the validity window.
    pub not_after_unix: i64,
}

impl std::fmt::Debug for CertBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertBundle")
            .field("fingerprint", &self.fingerprint)
            .field("cert_len", &self.cert_der.len())
            .field("not_before_unix", &self.not_before_unix)
            .field("not_after_unix", &self.not_after_unix)
            .finish_non_exhaustive()
    }
}

/// Generates a fresh Ed25519 keypair and self-signed certificate in memory.
pub fn generate_self_signed() -> Result<CertBundle> {
    let rng = SystemRandom::new();

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("failed to generate an Ed25519 key pair"))?;
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("failed to parse the freshly generated Ed25519 key"))?;

    let public_key = key_pair.public_key();
    let serial = random_serial(&rng)?;

    let now = unix_now();
    let not_before = now - 60;
    let not_after = now + ONE_YEAR_SECS;

    let tbs = build_tbs_certificate(&serial, public_key.as_ref(), not_before, not_after);
    let signature = key_pair.sign(&tbs);
    let cert_der = build_certificate(&tbs, signature.as_ref());

    let fingerprint = colon_hex(&sha256(&cert_der));

    Ok(CertBundle {
        cert_der,
        key_der: pkcs8.as_ref().to_vec(),
        fingerprint,
        not_before_unix: not_before,
        not_after_unix: not_after,
    })
}

fn random_serial(rng: &SystemRandom) -> Result<[u8; 16]> {
    use ring::rand::SecureRandom;
    let mut serial = [0u8; 16];
    rng.fill(&mut serial)
        .map_err(|_| anyhow!("failed to generate a certificate serial number"))?;
    // Force a positive, non-zero integer that is unlikely to collide.
    serial[0] = (serial[0] & 0x7f) | 0x01;
    Ok(serial)
}

fn build_tbs_certificate(
    serial: &[u8],
    public_key: &[u8],
    not_before: i64,
    not_after: i64,
) -> Vec<u8> {
    let algorithm = algorithm_identifier();
    let name = name("otailrouter");
    let validity = sequence(&[
        utc_time(&format_utc_time(not_before)),
        utc_time(&format_utc_time(not_after)),
    ]);
    let spki = sequence(&[algorithm_identifier(), bit_string(public_key)]);

    sequence(&[
        // version [0] EXPLICIT INTEGER { v3(2) }
        tlv(0xa0, &integer(&[2])),
        integer(serial),
        algorithm,
        name.clone(),
        validity,
        name,
        spki,
    ])
}

fn build_certificate(tbs: &[u8], signature: &[u8]) -> Vec<u8> {
    sequence(&[tbs.to_vec(), algorithm_identifier(), bit_string(signature)])
}

fn algorithm_identifier() -> Vec<u8> {
    sequence(&[oid(OID_ED25519)])
}

fn name(common_name: &str) -> Vec<u8> {
    let attribute = sequence(&[oid(OID_COMMON_NAME), utf8_string(common_name)]);
    sequence(&[set(&[attribute])])
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn format_utc_time(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        year.rem_euclid(100),
        month,
        day,
        hour,
        minute,
        second
    )
}

/// Converts a count of days since the Unix epoch into a civil (year, month, day).
///
/// This is Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let mut bytes = Vec::new();
    let mut value = len;
    while value > 0 {
        bytes.push((value & 0xff) as u8);
        value >>= 8;
    }
    bytes.reverse();
    let mut out = Vec::with_capacity(bytes.len() + 1);
    out.push(0x80 | bytes.len() as u8);
    out.extend_from_slice(&bytes);
    out
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    tlv(0x30, &content)
}

fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    tlv(0x31, &content)
}

fn integer(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let mut content = Vec::with_capacity(trimmed.len() + 1);
    if !trimmed.is_empty() && trimmed[0] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(trimmed);
    tlv(0x02, &content)
}

fn oid(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(0);
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

fn utf8_string(value: &str) -> Vec<u8> {
    tlv(0x0c, value.as_bytes())
}

fn utc_time(value: &str) -> Vec<u8> {
    tlv(0x17, value.as_bytes())
}

/// Returns the SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Formats a byte slice as colon-separated lowercase hex.
pub fn colon_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push(':');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_parseable_certificate() {
        let bundle = generate_self_signed().unwrap();
        assert!(!bundle.cert_der.is_empty());
        assert!(!bundle.key_der.is_empty());
        assert_eq!(
            bundle.cert_der[0], 0x30,
            "certificate must be a DER SEQUENCE"
        );
        assert_eq!(bundle.fingerprint.split(':').count(), 32);
        assert!(bundle.not_after_unix > bundle.not_before_unix);
    }

    #[test]
    fn utc_time_is_well_formed() {
        // 2023-11-14T22:13:20Z
        assert_eq!(format_utc_time(1_700_000_000), "231114221320Z");
    }

    #[test]
    fn certificates_are_unique() {
        let first = generate_self_signed().unwrap();
        let second = generate_self_signed().unwrap();
        assert_ne!(first.fingerprint, second.fingerprint);
    }
}
