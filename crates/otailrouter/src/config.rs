//! Persistent daemon configuration.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use otr_proto::{
    DEFAULT_CIDR, DEFAULT_EXIT_TUN_IP, DEFAULT_IFACE, DEFAULT_MTU, DEFAULT_PORT,
    DEFAULT_SERVER_TUN_IP,
};

/// Server-side configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// UDP listen address.
    pub listen: String,
    /// TUN interface name.
    pub iface: String,
    /// Point-to-point subnet assigned to the server end.
    pub cidr: String,
    /// Server tunnel IP.
    pub server_tun_ip: String,
    /// Tunnel IP handed to the exit node.
    pub exit_tun_ip: String,
    /// Interface MTU.
    pub mtu: u16,
    /// Path to the token file.
    pub token_file: PathBuf,
    /// Path to the status IPC socket.
    pub socket_path: PathBuf,
    /// Periodic telemetry log interval.
    pub telemetry_interval_secs: u64,
    /// Route the VPS default gateway into the tunnel on start, restoring it on
    /// shutdown. Requires Linux and `CAP_NET_ADMIN`.
    #[serde(default)]
    pub redirect_gateway: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: format!("0.0.0.0:{DEFAULT_PORT}"),
            iface: DEFAULT_IFACE.to_string(),
            cidr: DEFAULT_CIDR.to_string(),
            server_tun_ip: DEFAULT_SERVER_TUN_IP.to_string(),
            exit_tun_ip: DEFAULT_EXIT_TUN_IP.to_string(),
            mtu: DEFAULT_MTU,
            token_file: PathBuf::from("/var/lib/otailrouter/token.json"),
            socket_path: PathBuf::from("/run/otailrouter/server.sock"),
            telemetry_interval_secs: 60,
            redirect_gateway: false,
        }
    }
}

/// Exit-node configuration written by `otailrouter join`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitConfig {
    /// Remote server endpoint (`host:port`).
    pub server: String,
    /// Shared join token.
    pub token: String,
    /// TUN interface name.
    pub iface: String,
    /// Local tunnel IP requested at start, overridden by the server's assignment.
    pub exit_tun_ip: String,
    /// Interface MTU, overridden by the server's assignment.
    pub mtu: u16,
    /// Egress interface override; omitted, empty or `auto` means auto-detect.
    #[serde(default)]
    pub egress_iface: Option<String>,
    /// Path to the status IPC socket.
    pub socket_path: PathBuf,
    /// Periodic telemetry log interval.
    pub telemetry_interval_secs: u64,
}

impl Default for ExitConfig {
    fn default() -> Self {
        Self {
            server: format!("127.0.0.1:{DEFAULT_PORT}"),
            token: String::new(),
            iface: DEFAULT_IFACE.to_string(),
            exit_tun_ip: DEFAULT_EXIT_TUN_IP.to_string(),
            mtu: DEFAULT_MTU,
            egress_iface: None,
            socket_path: PathBuf::from("/run/otailrouter/exit.sock"),
            telemetry_interval_secs: 60,
        }
    }
}

/// Default server config path, honouring `OTAILROUTER_SERVER_CONFIG`.
pub fn default_server_path() -> PathBuf {
    std::env::var("OTAILROUTER_SERVER_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/otailrouter/server.toml"))
}

/// Default exit config path, honouring `OTAILROUTER_EXIT_CONFIG`.
pub fn default_exit_path() -> PathBuf {
    std::env::var("OTAILROUTER_EXIT_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/otailrouter/exit.toml"))
}

/// Loads a server config, returning defaults if the file does not exist.
pub fn load_server(path: &Path) -> Result<ServerConfig> {
    if !path.exists() {
        return Ok(ServerConfig::default());
    }
    let data = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read server config {}", path.display()))?;
    toml::from_str(&data)
        .with_context(|| format!("failed to parse server config {}", path.display()))
}

/// Saves a server config, creating parent directories.
pub fn save_server(path: &Path, config: &ServerConfig) -> Result<()> {
    write_toml(path, config)
}

/// Loads an exit config, requiring the file to exist.
pub fn load_exit(path: &Path) -> Result<ExitConfig> {
    let data = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read exit config {}", path.display()))?;
    toml::from_str(&data).with_context(|| format!("failed to parse exit config {}", path.display()))
}

/// Saves an exit config with `0600` permissions.
pub fn save_exit(path: &Path, config: &ExitConfig) -> Result<()> {
    write_private_toml(path, config)
}

fn write_toml<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let data = toml::to_string_pretty(value)?;
    std::fs::write(path, data)
        .with_context(|| format!("failed to write config {}", path.display()))?;
    Ok(())
}

fn write_private_toml<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let data = toml::to_string_pretty(value)?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to open config {}", path.display()))?;
        file.write_all(data.as_bytes())?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("otr-config-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn server_config_roundtrips() {
        let dir = temp_dir("server");
        let path = dir.join("server.toml");
        let config = ServerConfig {
            listen: "0.0.0.0:5000".to_string(),
            mtu: 1400,
            ..ServerConfig::default()
        };
        save_server(&path, &config).unwrap();
        let loaded = load_server(&path).unwrap();
        assert_eq!(loaded.listen, "0.0.0.0:5000");
        assert_eq!(loaded.mtu, 1400);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_server_config_falls_back_to_defaults() {
        let dir = temp_dir("missing");
        let loaded = load_server(&dir.join("absent.toml")).unwrap();
        assert_eq!(loaded.listen, ServerConfig::default().listen);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exit_config_roundtrips() {
        let dir = temp_dir("exit");
        let path = dir.join("exit.toml");
        let config = ExitConfig {
            server: "203.0.113.10:4433".to_string(),
            token: "otr_test".to_string(),
            egress_iface: Some("wlan0".to_string()),
            ..ExitConfig::default()
        };
        save_exit(&path, &config).unwrap();
        let loaded = load_exit(&path).unwrap();
        assert_eq!(loaded.server, "203.0.113.10:4433");
        assert_eq!(loaded.egress_iface.as_deref(), Some("wlan0"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shipped_example_configs_parse() {
        let server: ServerConfig =
            toml::from_str(include_str!("../../../examples/server.toml.example")).unwrap();
        assert_eq!(server.mtu, DEFAULT_MTU);
        assert_eq!(server.exit_tun_ip, DEFAULT_EXIT_TUN_IP);

        let exit: ExitConfig =
            toml::from_str(include_str!("../../../examples/exit.toml.example")).unwrap();
        assert_eq!(exit.egress_iface.as_deref(), Some("auto"));
        assert_eq!(exit.iface, DEFAULT_IFACE);
    }
}
