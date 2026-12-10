//! Join-token generation, hashing and atomic on-disk persistence.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use otr_proto::{SECRET_LEN, TOKEN_PREFIX};

use crate::x509::sha256;

/// On-disk representation of the active join token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRecord {
    /// Schema version for forward compatibility.
    pub version: u32,
    /// Full token, including the `otr_` prefix.
    pub token: String,
    /// SHA-256 of the full token, stored for integrity checks and display.
    pub token_hash: String,
    /// Unix timestamp of when the token was minted.
    pub created_at_unix: u64,
}

impl TokenRecord {
    /// Returns the raw 32-byte secret embedded in the token.
    pub fn secret(&self) -> Result<[u8; SECRET_LEN]> {
        secret_from_token(&self.token)
    }

    /// Returns a short fingerprint of the token safe to show in status output.
    pub fn hint(&self) -> String {
        let visible = self.token.chars().take(12).collect::<String>();
        format!("{visible}...")
    }
}

/// Manages the token file, creating parent directories and applying `0600`.
#[derive(Debug, Clone)]
pub struct TokenStore {
    path: PathBuf,
}

impl TokenStore {
    /// Creates a store rooted at an explicit token file path.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the default token path, honouring the `OTAILROUTER_TOKEN_FILE`
    /// environment override and otherwise using `/var/lib/otailrouter/token.json`.
    pub fn default_path() -> PathBuf {
        if let Ok(path) = std::env::var("OTAILROUTER_TOKEN_FILE") {
            return PathBuf::from(path);
        }
        PathBuf::from("/var/lib/otailrouter/token.json")
    }

    /// Returns the backing file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads the token record from disk.
    pub fn load(&self) -> Result<TokenRecord> {
        let data = fs::read(&self.path)
            .with_context(|| format!("failed to read token file {}", self.path.display()))?;
        let record: TokenRecord = serde_json::from_slice(&data)
            .with_context(|| format!("failed to parse token file {}", self.path.display()))?;
        Ok(record)
    }

    /// Loads the token record, minting and persisting one if it does not exist.
    pub fn load_or_create(&self) -> Result<TokenRecord> {
        match self.load() {
            Ok(record) => Ok(record),
            Err(_) if !self.path.exists() => self.regenerate(),
            Err(err) => Err(err),
        }
    }

    /// Generates a brand new token and atomically replaces the on-disk record.
    pub fn regenerate(&self) -> Result<TokenRecord> {
        let token = generate_token()?;
        self.save(&token)
    }

    /// Persists `token`, writing through a temporary file and renaming it so a
    /// crash can never leave a partially written token behind.
    pub fn save(&self, token: &str) -> Result<TokenRecord> {
        let record = TokenRecord {
            version: 1,
            token: token.to_string(),
            token_hash: hex(&sha256(token.as_bytes())),
            created_at_unix: unix_now(),
        };

        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)
                .with_context(|| format!("failed to create token directory {}", dir.display()))?;
            restrict_dir(dir)?;
        }

        let tmp_path = self.path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(&record)?;
        {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&tmp_path)
                .with_context(|| format!("failed to open {}", tmp_path.display()))?;
            file.write_all(&data)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &self.path)
            .with_context(|| format!("failed to replace token file {}", self.path.display()))?;
        Ok(record)
    }
}

fn restrict_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(dir, perms).ok();
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Generates a fresh `otr_<base64url>` token backed by 256 bits of entropy.
pub fn generate_token() -> Result<String> {
    let mut secret = [0u8; SECRET_LEN];
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| anyhow!("failed to gather entropy for a new token"))?;
    Ok(format!(
        "{TOKEN_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret)
    ))
}

/// Decodes the raw secret out of a token string.
pub fn secret_from_token(token: &str) -> Result<[u8; SECRET_LEN]> {
    let encoded = token
        .strip_prefix(TOKEN_PREFIX)
        .ok_or_else(|| anyhow!("token is missing the {TOKEN_PREFIX} prefix"))?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| anyhow!("token is not valid base64url"))?;
    if decoded.len() != SECRET_LEN {
        return Err(anyhow!(
            "token secret must be {SECRET_LEN} bytes, got {}",
            decoded.len()
        ));
    }
    let mut out = [0u8; SECRET_LEN];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Returns the SHA-256 hash of a token as lowercase hex.
pub fn token_hash(token: &str) -> String {
    hex(&sha256(token.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generated_tokens_are_prefixed_and_decodable() {
        let token = generate_token().unwrap();
        assert!(token.starts_with(TOKEN_PREFIX));
        let secret = secret_from_token(&token).unwrap();
        assert_eq!(secret.len(), SECRET_LEN);
    }

    #[test]
    fn tokens_are_unique() {
        assert_ne!(generate_token().unwrap(), generate_token().unwrap());
    }

    #[test]
    fn store_roundtrips_and_regenerates() {
        let dir = tempdir().unwrap();
        let store = TokenStore::new(dir.path().join("token.json"));
        let first = store.load_or_create().unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(first.token, loaded.token);

        let second = store.regenerate().unwrap();
        assert_ne!(first.token, second.token);
        // The secret of the old token must no longer resolve to the stored one.
        assert_ne!(
            store.load().unwrap().secret().unwrap(),
            first.secret().unwrap()
        );
    }

    #[test]
    fn rejects_malformed_tokens() {
        assert!(secret_from_token("nope").is_err());
        assert!(secret_from_token("otr_short").is_err());
    }
}
