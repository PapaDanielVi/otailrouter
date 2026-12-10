//! HMAC-SHA256 channel-binding proofs used for mutual authentication.
//!
//! Both peers derive a `channel_binding` value from the live TLS 1.3 handshake
//! via the RFC 5705 exporter. Because the binding is tied to the ephemeral
//! certificate and handshake transcript, a man-in-the-middle terminating the
//! TLS session on each side ends up with two different bindings and cannot
//! produce a valid proof without the shared token.

use ring::hmac;
use subtle::ConstantTimeEq;

use otr_proto::SECRET_LEN;

/// Domain separation prefix the exit node mixes into its proof.
const CLIENT_LABEL: &[u8] = b"client";

/// Domain separation prefix the server mixes into its proof.
const SERVER_LABEL: &[u8] = b"server";

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SECRET_LEN] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&key, data);
    let mut out = [0u8; SECRET_LEN];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Computes the exit node's `AuthHello` proof.
pub fn client_proof(
    secret: &[u8; SECRET_LEN],
    channel_binding: &[u8; SECRET_LEN],
    client_nonce: &[u8; SECRET_LEN],
) -> [u8; SECRET_LEN] {
    let mut data = Vec::with_capacity(CLIENT_LABEL.len() + 2 * SECRET_LEN);
    data.extend_from_slice(CLIENT_LABEL);
    data.extend_from_slice(channel_binding);
    data.extend_from_slice(client_nonce);
    hmac_sha256(secret, &data)
}

/// Computes the server's `AuthAck` proof.
pub fn server_proof(
    secret: &[u8; SECRET_LEN],
    channel_binding: &[u8; SECRET_LEN],
    client_nonce: &[u8; SECRET_LEN],
    server_nonce: &[u8; SECRET_LEN],
) -> [u8; SECRET_LEN] {
    let mut data = Vec::with_capacity(SERVER_LABEL.len() + 3 * SECRET_LEN);
    data.extend_from_slice(SERVER_LABEL);
    data.extend_from_slice(channel_binding);
    data.extend_from_slice(client_nonce);
    data.extend_from_slice(server_nonce);
    hmac_sha256(secret, &data)
}

/// Constant-time comparison of two proofs.
pub fn proofs_match(expected: &[u8; SECRET_LEN], provided: &[u8; SECRET_LEN]) -> bool {
    expected.ct_eq(provided).into()
}

/// Fills a buffer with cryptographically secure random bytes.
pub fn random_nonce() -> [u8; SECRET_LEN] {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut nonce = [0u8; SECRET_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .expect("operating system RNG must be available");
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proofs_are_session_bound() {
        let secret = [1u8; SECRET_LEN];
        let binding_a = [2u8; SECRET_LEN];
        let binding_b = [3u8; SECRET_LEN];
        let client_nonce = [4u8; SECRET_LEN];

        let proof = client_proof(&secret, &binding_a, &client_nonce);
        assert!(proofs_match(&proof, &proof));
        // A different channel binding (i.e. a MITM session) must not match.
        assert!(!proofs_match(
            &proof,
            &client_proof(&secret, &binding_b, &client_nonce)
        ));
    }

    #[test]
    fn wrong_token_is_rejected() {
        let binding = [7u8; SECRET_LEN];
        let client_nonce = [8u8; SECRET_LEN];
        let server_nonce = [9u8; SECRET_LEN];

        let good = server_proof(&[1u8; SECRET_LEN], &binding, &client_nonce, &server_nonce);
        let bad = server_proof(&[2u8; SECRET_LEN], &binding, &client_nonce, &server_nonce);
        assert!(!proofs_match(&good, &bad));
    }

    #[test]
    fn server_and_client_proofs_differ() {
        let secret = [5u8; SECRET_LEN];
        let binding = [6u8; SECRET_LEN];
        let client_nonce = [7u8; SECRET_LEN];
        let server_nonce = [8u8; SECRET_LEN];
        let client = client_proof(&secret, &binding, &client_nonce);
        let server = server_proof(&secret, &binding, &client_nonce, &server_nonce);
        assert!(!proofs_match(&client, &server));
    }
}
