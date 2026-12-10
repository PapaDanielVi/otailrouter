//! Cryptographic building blocks for otailrouter.
//!
//! This crate covers the three pieces the tunnel daemons need before any packet
//! can flow: ephemeral TLS identity generation, join-token minting/storage and
//! the HMAC channel-binding proofs that turn a self-signed TLS session into a
//! mutually authenticated one.

pub mod hmac;
pub mod quic;
pub mod token;
pub mod x509;

pub use hmac::{client_proof, proofs_match, random_nonce, server_proof};
pub use quic::{client_config, server_config, transport_config};
pub use token::{generate_token, secret_from_token, token_hash, TokenRecord, TokenStore};
pub use x509::{generate_self_signed, CertBundle};
